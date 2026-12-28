package io.elftrace.app.ui.screens

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Undo
import androidx.compose.material.icons.filled.AccountTree
import androidx.compose.material.icons.filled.ArrowForward
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CallSplit
import androidx.compose.material.icons.filled.Checklist
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.SaveAlt
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Timeline
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.google.gson.GsonBuilder
import io.elftrace.app.core.models.CallHierarchy
import io.elftrace.app.core.models.ElfInfo
import io.elftrace.app.core.models.EmuArch
import io.elftrace.app.core.models.Instruction
import io.elftrace.app.core.models.PatchPropagationReport
import io.elftrace.app.core.models.PatchResult
import io.elftrace.app.core.models.TraceValueReport
import io.elftrace.app.core.models.XRefItem
import io.elftrace.app.ui.OnKeyCommand
import io.elftrace.app.ui.RowSelection
import io.elftrace.app.ui.SelectionAction
import io.elftrace.app.ui.SelectionBar
import io.elftrace.app.ui.components.ClampedCodeFontScale
import io.elftrace.app.ui.components.EmulationPanel
import io.elftrace.app.ui.copyText
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.viewmodel.CodeName
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.KeyCommand
import io.elftrace.app.viewmodel.Screen

/**
 * One decoded instruction: address, bytes, mnemonic and operands are the
 * payload; the annotation under them is commentary in [AnnotationText], so it
 * never competes with the code it describes.
 */
@Composable
internal fun InstructionRow(
    ins: Instruction,
    isCurrent: Boolean,
    onClick: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(4.dp))
            .background(if (isCurrent) colors.primary.copy(alpha = 0.10f) else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(horizontal = 6.dp, vertical = 4.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "0x${"%08X".format(ins.address)}",
                color = colors.address,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 12.sp,
                softWrap = false,
                modifier = Modifier.padding(end = 4.dp).widthIn(min = 82.dp)
            )

            Text(
                text = ins.bytesHex,
                color = colors.hexBytes,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 11.sp,
                softWrap = false,
                modifier = Modifier.padding(end = 4.dp).widthIn(min = 88.dp)
            )

            Text(
                text = ins.mnemonic,
                color = colors.mnemonic,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
                softWrap = false,
                modifier = Modifier.padding(end = 4.dp).widthIn(min = 48.dp)
            )

            Text(
                text = ins.op_str,
                color = colors.operands,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 12.sp
            )
        }

        if (!ins.comment.isNullOrEmpty()) {
            AnnotationText(
                text = ins.comment,
                modifier = Modifier.padding(start = 86.dp, top = 1.dp)
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
fun DisasmScreen(viewModel: ELFTraceViewModel) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    // One live toast: Android queues toasts, so a patch confirmed while an older
    // toast is still up used to read as a late, unrelated message.
    val currentToast = remember { mutableStateOf<Toast?>(null) }
    fun toast(text: String, duration: Int = Toast.LENGTH_SHORT) {
        currentToast.value?.cancel()
        currentToast.value = Toast.makeText(context, text, duration).also { it.show() }
    }
    val instructions by viewModel.instructions.collectAsState()
    val symbolName by viewModel.selectedSymbolName.collectAsState()
    val currentAddr by viewModel.currentAddress.collectAsState()
    val elfInfo by viewModel.elfInfo.collectAsState()
    val origin by viewModel.origin.collectAsState()
    val undoDepth by viewModel.undoDepth.collectAsState()
    val canGoBack by viewModel.canGoBack.collectAsState()
    val bookmarks by viewModel.bookmarks.collectAsState()
    // A reference opens the listing inside a function; what acts on the function
    // takes its start.
    val functionAddr = remember(elfInfo, currentAddr) { elfInfo?.functionStart(currentAddr) ?: currentAddr }
    val bookmark = bookmarks.firstOrNull { it.address == currentAddr }
        ?: bookmarks.firstOrNull { it.address == functionAddr }
    val isBookmarked = bookmark != null
    var asked by remember { mutableStateOf<CodeName?>(null) }
    asked?.let { FunctionDialog(viewModel, it) { asked = null } }

    var selectedInsn by remember { mutableStateOf<Instruction?>(null) }
    var xrefsList by remember { mutableStateOf<List<XRefItem>>(emptyList()) }
    var showXrefDialog by remember { mutableStateOf(false) }
    var xrefDialogTitle by remember { mutableStateOf("Cross-References") }

    var showHierarchyDialog by remember { mutableStateOf(false) }
    var callHierarchy by remember { mutableStateOf(CallHierarchy()) }

    var showTraceDialog by remember { mutableStateOf(false) }
    var traceReport by remember { mutableStateOf(TraceValueReport()) }
    // The seed register follows the loaded image's ABI: x0 has no meaning on
    // ARM32 or x86, so a hardcoded one failed before the dialog could open.
    val traceDefaultRegister = remember(elfInfo?.e_machine) { viewModel.traceDefaultRegister() }
    var traceTarget by remember { mutableStateOf(traceDefaultRegister) }
    LaunchedEffect(elfInfo) {
        traceTarget = traceDefaultRegister
        traceReport = TraceValueReport()
    }

    fun runTrace(target: String) {
        traceTarget = target
        // The previous report stays on screen until the next one lands: the
        // query takes milliseconds, so a spinner would only blink once.
        viewModel.loadTraceValue(currentAddr, target) { report ->
            traceReport = report
        }
    }

    var showGotoDialog by remember { mutableStateOf(false) }
    var gotoAddressInput by remember { mutableStateOf("") }

    val clipboardManager = LocalClipboardManager.current
    OnKeyCommand(viewModel.keyCommands, KeyCommand.GoTo) {
        gotoAddressInput = ""
        showGotoDialog = true
    }
    val picked = remember(currentAddr) { RowSelection<Long>() }
    val modifiers = LocalWindowInfo.current.keyboardModifiers
    // Without picked rows, the whole listing.
    val copyRows = {
        val rows = if (picked.active) instructions.filter { it.address in picked } else instructions
        copyText(
            context, clipboardManager,
            rows.joinToString("\n") { "0x${"%08X".format(it.address)}  ${it.mnemonic} ${it.op_str}".trim() },
            "Copied ${plural(rows.size, "instruction")}"
        )
        picked.clear()
    }
    OnKeyCommand(viewModel.keyCommands, KeyCommand.Copy, enabled = instructions.isNotEmpty(), action = copyRows)
    OnKeyCommand(viewModel.keyCommands, KeyCommand.Patch) {
        val row = instructions.singleOrNull { it.address in picked }
        if (row != null) {
            viewModel.instructionEditor.open(row.address, "${row.mnemonic} ${row.op_str}".trim())
        } else {
            Toast.makeText(context, "Select one instruction first", Toast.LENGTH_SHORT).show()
        }
    }
    var showFridaDialog by remember { mutableStateOf(false) }
    var fridaCode by remember { mutableStateOf("") }

    var showRenameDialog by remember { mutableStateOf(false) }
    var renameInput by remember { mutableStateOf("") }

    val editor by viewModel.instructionEditor.state.collectAsState()

    // Patch propagation review state (ExactClone = 1, Callers = 2).
    var showPropagateDialog by remember { mutableStateOf(false) }
    var propagateInsnAddr by remember { mutableLongStateOf(0L) }
    var propagateSeedLabel by remember { mutableStateOf("") }

    // Emulation state (Unicorn): args form, in-flight flag and the last report.
    var showEmulateDialog by remember { mutableStateOf(false) }
    var emulateRunning by remember { mutableStateOf(false) }

    // Clean function title (e.g. JNIBridge -> info0 instead of full package that wraps mid-word)
    val shortTitle = remember(symbolName, currentAddr) {
        if (symbolName.contains(" -> ")) {
            val parts = symbolName.split(" -> ")
            val shortClass = parts[0].substringAfterLast('.')
            "$shortClass -> ${parts[1]}"
        } else if (symbolName.contains("::")) {
            symbolName.substringAfterLast("::")
        } else if (symbolName.isNotEmpty()) {
            symbolName
        } else {
            "0x${"%08X".format(currentAddr)}"
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.bg)
            .padding(8.dp)
    ) {
        // Function header: identity and address share one line, actions sit on
        // the next and a hairline closes the block. No card, so the disassembly
        // below starts higher and reads as the payload.
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (canGoBack) {
                IconButton(
                    onClick = { viewModel.goBack() },
                    modifier = Modifier.size(30.dp)
                ) {
                    Icon(
                        Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back to previous function",
                        tint = colors.primary,
                        modifier = Modifier.size(18.dp)
                    )
                }
                Spacer(Modifier.width(4.dp))
            }
            Text(
                text = shortTitle,
                color = colors.textPrimary,
                fontSize = 13.5.sp,
                fontFamily = LocalCodeFontFamily.current,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier
                    .weight(1f)
                    .clickable(
                        enabled = elfInfo != null && currentAddr != 0L,
                        onClickLabel = "Rename, find uses or add a note"
                    ) { asked = CodeName(functionAddr, symbolName) }
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = "0x${"%08X".format(currentAddr)}",
                color = colors.address,
                fontSize = 10.sp,
                fontFamily = LocalCodeFontFamily.current,
                maxLines = 1
            )
            IconButton(
                onClick = { viewModel.toggleBookmark(bookmark?.address ?: functionAddr, symbolName) },
                modifier = Modifier.size(30.dp)
            ) {
                Icon(
                    Icons.Default.Star,
                    contentDescription = if (isBookmarked) "Remove bookmark" else "Add bookmark",
                    tint = if (isBookmarked) colors.annotation else colors.textSecondary,
                    modifier = Modifier.size(17.dp)
                )
            }
        }
        if (!bookmark?.note.isNullOrEmpty()) {
            NoteLine(bookmark.note, Modifier.padding(top = 4.dp)) { asked = CodeName(functionAddr, symbolName) }
        }

        Spacer(Modifier.height(4.dp))

        FitRow(modifier = Modifier.fillMaxWidth(), spacing = 6.dp) {
            ActionPill("Run", Icons.Default.PlayArrow, Modifier) { showEmulateDialog = true }
            ActionPill("Go To", Icons.Default.ArrowForward, Modifier) {
                gotoAddressInput = ""
                showGotoDialog = true
            }
            // Four pills have to share a 360 dp row: "Calls" keeps its label
            // whole where "Hierarchy" would ellipsise.
            ActionPill("Calls", Icons.Default.AccountTree, Modifier) {
                viewModel.loadHierarchy(currentAddr) { hierarchy ->
                    callHierarchy = hierarchy
                    showHierarchyDialog = true
                }
            }
            ActionPill("Trace", Icons.Default.Timeline, Modifier) {
                val seed = firstRegisterOperand(selectedInsn) ?: traceDefaultRegister
                showTraceDialog = true
                runTrace(seed)
            }
        }

        Spacer(Modifier.height(6.dp))

        SelectionBar(picked, Modifier.padding(bottom = 6.dp)) {
            SelectionAction("NOP") {
                viewModel.nopRows(picked.keys.sorted()) { count, error ->
                    Toast.makeText(
                        context,
                        "Replaced ${plural(count, "instruction")}" + error?.let { ", then: $it" }.orEmpty(),
                        if (error == null) Toast.LENGTH_SHORT else Toast.LENGTH_LONG
                    ).show()
                }
                picked.clear()
            }
            SelectionAction("Copy", copyRows)
        }

        // Disassembly list with native text selection.
        SelectionContainer(modifier = Modifier.fillMaxSize()) {
            Box(modifier = Modifier.fillMaxSize()) {
                // The address/bytes/mnemonic/operand columns are fixed dp, so the
                // system font scale is capped here to keep them aligned.
                ClampedCodeFontScale {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        flingBehavior = rememberMomentumFlingBehavior(),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        items(
                            items = instructions,
                            key = { it.address },
                            contentType = { "instruction" }
                        ) { ins ->
                            InstructionRow(
                                ins = ins,
                                isCurrent = selectedInsn?.address == ins.address || ins.address in picked,
                                onClick = {
                                    picked.click(ins.address, modifiers, order = { instructions.map { it.address } }) {
                                        selectedInsn = ins
                                    }
                                }
                            )
                        }
                    }
                }
                if (instructions.isEmpty()) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(horizontal = 12.dp, vertical = 24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Eyebrow("NO INSTRUCTIONS")
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "Nothing decoded at this address.",
                            color = colors.textSecondary,
                            fontSize = 12.sp,
                            textAlign = androidx.compose.ui.text.style.TextAlign.Center
                        )
                    }
                }
            }
        }

        // Quick patch / jump / XREF sheet.
        if (selectedInsn != null) {
            val ins = selectedInsn!!
            val instructionLine = "0x${"%08X".format(ins.address)}  ${ins.mnemonic} ${ins.op_str}".trim()
            val branchTarget = parseBranchTarget(ins.mnemonic, ins.op_str)
            LaunchedEffect(ins) { viewModel.instructionEditor.select(ins.address) }
            val patched = { res: PatchResult, label: String ->
                if (res.success) toast("Patched: $label") else toast("${res.error}", Toast.LENGTH_LONG)
                selectedInsn = null
            }

            Dialog(
                onDismissRequest = { selectedInsn = null },
                properties = DialogProperties(usePlatformDefaultWidth = false)
            ) {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier
                        .widthIn(max = WideDialogMax)
                        .fillMaxWidth()
                        .padding(horizontal = 20.dp, vertical = 16.dp)
                        .heightIn(max = dialogMaxHeight(0.74f, 460.dp))
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .verticalScroll(rememberScrollState(), flingBehavior = rememberMomentumFlingBehavior())
                    ) {
                        // Header: the address over the decoded text, one tap to copy
                        // the whole line. No eyebrow — the monospace pair is enough.
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 16.dp, end = 6.dp, top = 8.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            Column(Modifier.weight(1f).padding(top = 2.dp)) {
                                Text(
                                    text = "0x${"%08X".format(ins.address)}",
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = 11.sp,
                                    color = colors.address,
                                    fontWeight = FontWeight.Medium
                                )
                                Spacer(Modifier.height(1.dp))
                                Text(
                                    text = "${ins.mnemonic} ${ins.op_str}".trim(),
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = 13.5.sp,
                                    color = colors.textPrimary,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                if (!ins.comment.isNullOrBlank()) {
                                    Spacer(Modifier.height(3.dp))
                                    AnnotationText(
                                        text = ins.comment,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                }
                            }
                            IconButton(
                                onClick = {
                                    clipboardManager.setText(AnnotatedString(instructionLine))
                                    Toast.makeText(context, "Instruction copied", Toast.LENGTH_SHORT).show()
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
                        Eyebrow("PATCH", Modifier.padding(horizontal = 16.dp))
                        Spacer(Modifier.height(6.dp))

                        // One segmented bar, four equal cells: the whole patch set
                        // reads in a single glance instead of four loose chips.
                        InstructionPatchBar(
                            presets = patchPresetsFor(isReturnInstruction(ins.mnemonic, ins.op_str)),
                            modifier = Modifier.padding(horizontal = 16.dp),
                            onPatch = { type, label ->
                                viewModel.applyQuickPatch(ins.address, type) { res -> patched(res, label) }
                            }
                        )
                        if (editor.ideasFor == ins.address && editor.ideas.isNotEmpty()) {
                            Spacer(Modifier.height(8.dp))
                            PatchIdeasBar(
                                ideas = editor.ideas,
                                modifier = Modifier.padding(horizontal = 16.dp),
                                onPatch = { idea, label ->
                                    viewModel.assemblePatch(ins.address, idea.instruction) { res -> patched(res, label) }
                                }
                            )
                        }

                        val navigateActions = buildList {
                            if (branchTarget != null) {
                                add(
                                    SheetAction("Jump", Icons.Default.ArrowForward) {
                                        viewModel.selectFunction(branchTarget, "sub_${"%08X".format(branchTarget)}")
                                        selectedInsn = null
                                    }
                                )
                            }
                            add(
                                SheetAction("Find XREFs", Icons.Default.AccountTree) {
                                    val target = branchTarget ?: ins.address
                                    viewModel.loadXrefsFor(target) { list ->
                                        xrefsList = list
                                        xrefDialogTitle = "XREFs to 0x${"%08X".format(target)}"
                                        showXrefDialog = true
                                    }
                                    selectedInsn = null
                                }
                            )
                            add(
                                SheetAction("Go to IDA View", Icons.Default.List) {
                                    viewModel.idaJumpTarget.value = ins.address
                                    viewModel.symbolFilter.value = "ida"
                                    viewModel.navigateTo(Screen.Files)
                                    selectedInsn = null
                                }
                            )
                        }
                        val editActions = listOf(
                            SheetAction("Assemble", Icons.Default.Build) {
                                viewModel.instructionEditor.open(ins.address, "${ins.mnemonic} ${ins.op_str}".trim())
                                selectedInsn = null
                            },
                            SheetAction("Rename", Icons.Default.Edit) {
                                renameInput = symbolName
                                showRenameDialog = true
                                selectedInsn = null
                            }
                        )
                        val globalActions = listOf(
                            SheetAction("Propagate", Icons.Default.CallSplit) {
                                propagateInsnAddr = ins.address
                                propagateSeedLabel = "${ins.mnemonic} ${ins.op_str}".trim()
                                showPropagateDialog = true
                                selectedInsn = null
                            },
                            SheetAction("Frida", Icons.Default.Bolt, colors.primary) {
                                fridaCode = generateFridaHook(
                                    moduleName = viewModel.currentFileName.value.ifEmpty { "libtarget.so" },
                                    funcName = symbolName,
                                    address = ins.address,
                                    thumb = isThumbCode(viewModel.elfInfo.value, ins.address)
                                )
                                showFridaDialog = true
                                selectedInsn = null
                            }
                        )

                        val documentActions = listOf(
                            SheetAction("Select", Icons.Default.Checklist, colors.textPrimary) {
                                picked.toggle(ins.address)
                                selectedInsn = null
                            },
                            SheetAction(
                                label = if (undoDepth > 0) "Undo ($undoDepth)" else "Undo",
                                icon = Icons.AutoMirrored.Filled.Undo,
                                tint = colors.textPrimary,
                                enabled = undoDepth > 0
                            ) {
                                viewModel.undoLastPatch { addr ->
                                    Toast.makeText(
                                        context,
                                        if (addr >= 0) "Undid patch at 0x${addr.toString(16)}" else "Nothing to undo",
                                        Toast.LENGTH_SHORT
                                    ).show()
                                }
                            },
                            SheetAction("Export", Icons.Default.SaveAlt, colors.primary) {
                                viewModel.savePatchedBinary(context) { outcome ->
                                    when (outcome) {
                                        is io.elftrace.app.viewmodel.ELFTraceViewModel.SaveOutcome.Public ->
                                            Toast.makeText(context, "Saved to ${outcome.path}", Toast.LENGTH_LONG).show()
                                        io.elftrace.app.viewmodel.ELFTraceViewModel.SaveOutcome.Failed ->
                                            Toast.makeText(context, "Failed to export binary", Toast.LENGTH_SHORT).show()
                                    }
                                    selectedInsn = null
                                }
                            }
                        )

                        Spacer(Modifier.height(6.dp))
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            SheetActionGrid(
                                actions = navigateActions + editActions + globalActions,
                                columns = 3
                            )
                            SheetActionGrid(
                                actions = documentActions,
                                columns = 3,
                                tileHeight = 38.dp,
                                inline = true
                            )
                        }

                        Spacer(Modifier.height(18.dp))
                    }
                }
            }
        }

        if (showGotoDialog) {
            AlertDialog(onDismissRequest = { showGotoDialog = false }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp).heightIn(max = dialogMaxHeight())
                ) {
                    Column(modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
                        Text(tr("Go to Address"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(4.dp))
                        Text("Enter virtual address to disassemble:", color = colors.textSecondary, fontSize = 11.sp)
                        Spacer(Modifier.height(8.dp))
                        OutlinedTextField(
                            value = gotoAddressInput,
                            onValueChange = { gotoAddressInput = it },
                            label = { Text(tr("Enter Hex Address")) },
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
                        DialogFooter {
                            DialogSecondaryButton(label = "Cancel", onClick = { showGotoDialog = false })
                            Spacer(Modifier.width(8.dp))
                            DialogPrimaryButton(
                                label = "Jump",
                                onClick = {
                                    val clean = gotoAddressInput.trim().removePrefix("0x").removePrefix("0X")
                                    val addr = clean.toLongOrNull(16)
                                    if (addr != null) {
                                        viewModel.selectFunction(addr, "sub_${"%08X".format(addr)}")
                                        showGotoDialog = false
                                    } else {
                                        Toast.makeText(context, "Invalid hex address", Toast.LENGTH_SHORT).show()
                                    }
                                }
                            )
                        }
                    }
                }
            }
        }

        if (showXrefDialog) {
            val count = xrefsList.size
            val countText = when (count) {
                0 -> "No callers found"
                1 -> "1 caller found"
                else -> "$count callers found"
            }
            AlertDialog(onDismissRequest = { showXrefDialog = false }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp).heightIn(max = dialogMaxHeight())
                ) {
                    Column(modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
                        Text("$countText: ${tr(xrefDialogTitle)}", color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(8.dp))
                        // Only true call sites (bl/blx) are safe to NOP in bulk.
                        // Branch refs (b, b.cond, cbz, tbz) are excluded because
                        // neutralising them can change control flow.
                        val callers = xrefsList.filter { it.kind == "Call" }
                        var confirmPatchAll by remember { mutableStateOf(false) }
                        if (callers.isNotEmpty()) {
                            if (confirmPatchAll) {
                                Text(
                                    "This NOPs the call at each caller site. Continue?",
                                    color = colors.textSecondary, fontSize = 11.sp
                                )
                                DialogFooter(horizontalArrangement = Arrangement.End) {
                                    DialogSecondaryButton(label = "No", onClick = { confirmPatchAll = false })
                                    Spacer(Modifier.width(8.dp))
                                    DialogPrimaryButton(
                                        label = "Patch All",
                                        onClick = {
                                            confirmPatchAll = false
                                            viewModel.patchCallers(callers.map { it.from_address }) { applied, skipped ->
                                                toast(
                                                    "Patched " + applied +
                                                        (if (skipped > 0) ", skipped " + skipped else "")
                                                )
                                            }
                                        }
                                    )
                                }
                                Spacer(Modifier.height(8.dp))
                            }
                        }
                        if (xrefsList.isEmpty()) {
                            Text("No callers or references found for this address in the binary.", color = colors.textSecondary, fontSize = 12.sp)
                        } else {
                            LazyColumn(
                                modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
                                flingBehavior = rememberMomentumFlingBehavior(),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                items(xrefsList) { ref ->
                                    Card(
                                        colors = CardDefaults.cardColors(containerColor = colors.card),
                                        shape = RoundedCornerShape(8.dp),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clip(RoundedCornerShape(8.dp))
                                            .clickable {
                                                viewModel.selectFunction(ref.from_address, ref.caller_func ?: "caller")
                                                showXrefDialog = false
                                            }
                                    ) {
                                        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
                                            Text("[${ref.kind}] in ${ref.caller_func ?: "sub_" + "%06X".format(ref.from_address)}", color = colors.annotation, fontFamily = LocalCodeFontFamily.current, fontSize = 11.sp, fontWeight = FontWeight.Normal)
                                            Text("0x${"%08X".format(ref.from_address)}: ${ref.instruction}", color = colors.textSecondary, fontFamily = LocalCodeFontFamily.current, fontSize = 11.sp)
                                        }
                                    }
                                }
                            }
                        }
                        DialogFooter {
                            // The confirmation row above already carries Patch All;
                            // showing it here too would put two on screen at once.
                            if (callers.isNotEmpty() && !confirmPatchAll) {
                                DialogPrimaryButton(label = "Patch All", onClick = { confirmPatchAll = true })
                                Spacer(Modifier.width(8.dp))
                            }
                            DialogCloseButton(onClick = { showXrefDialog = false })
                        }
                    }
                }
            }
        }

        if (showHierarchyDialog) {
            var selectedTab by remember { mutableIntStateOf(if (callHierarchy.callers.isNotEmpty()) 0 else 1) }

            AlertDialog(onDismissRequest = { showHierarchyDialog = false }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 6.dp).heightIn(max = dialogMaxHeight())
                ) {
                    Column(modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
                        Text(
                            text = shortTitle,
                            color = colors.primary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                            lineHeight = 20.sp
                        )
                        Spacer(Modifier.height(8.dp))

                        SegmentedTabs(
                            labels = listOf(
                                tr("Callers (%s)", callHierarchy.callers.size),
                                tr("Callees (%s)", callHierarchy.callees.size)
                            ),
                            selected = selectedTab,
                            onSelect = { selectedTab = it }
                        )

                        Spacer(Modifier.height(10.dp))

                        val momentumFling = rememberMomentumFlingBehavior()

                        if (selectedTab == 0) {
                            if (callHierarchy.callers.isEmpty()) {
                                Box(modifier = Modifier.fillMaxWidth().padding(vertical = 24.dp), contentAlignment = Alignment.Center) {
                                    Text("No incoming callers found in binary.", color = colors.textSecondary, fontSize = 12.sp)
                                }
                            } else {
                                LazyColumn(
                                    modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
                                    flingBehavior = momentumFling,
                                    verticalArrangement = Arrangement.spacedBy(2.dp)
                                ) {
                                    items(callHierarchy.callers) { ref ->
                                        val name = ref.caller_func ?: "sub_" + "%06X".format(ref.from_address)
                                        FlatRow(
                                            onClick = {
                                                viewModel.selectFunction(ref.from_address, ref.caller_func ?: "caller")
                                                showHierarchyDialog = false
                                            },
                                            onClickLabel = "Open $name"
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Row(verticalAlignment = Alignment.CenterVertically) {
                                                    Text(
                                                        name,
                                                        color = colors.textPrimary,
                                                        fontFamily = LocalCodeFontFamily.current,
                                                        fontSize = 11.5.sp,
                                                        fontWeight = FontWeight.Bold,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis,
                                                        modifier = Modifier.weight(1f)
                                                    )
                                                    Spacer(Modifier.width(10.dp))
                                                    Text(
                                                        "0x${"%08X".format(ref.from_address)}",
                                                        color = colors.address,
                                                        fontFamily = LocalCodeFontFamily.current,
                                                        fontSize = 10.sp
                                                    )
                                                }
                                                Text(
                                                    ref.instruction,
                                                    color = colors.textSecondary,
                                                    fontFamily = LocalCodeFontFamily.current,
                                                    fontSize = 10.sp,
                                                    maxLines = 2,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            if (callHierarchy.callees.isEmpty()) {
                                Box(modifier = Modifier.fillMaxWidth().padding(vertical = 24.dp), contentAlignment = Alignment.Center) {
                                    Text("No outgoing function calls from this routine.", color = colors.textSecondary, fontSize = 12.sp)
                                }
                            } else {
                                LazyColumn(
                                    modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
                                    flingBehavior = momentumFling,
                                    verticalArrangement = Arrangement.spacedBy(2.dp)
                                ) {
                                    items(callHierarchy.callees) { callee ->
                                        val jni = callee.target_name.startsWith("JNI:") ||
                                            callee.target_name.startsWith("JavaVM:")
                                        val reachable = callee.target_address != 0L
                                        FlatRow(
                                            onClick = if (reachable) {
                                                {
                                                    viewModel.selectFunction(callee.target_address, callee.target_name)
                                                    showHierarchyDialog = false
                                                }
                                            } else {
                                                null
                                            },
                                            onClickLabel = if (reachable) "Open ${callee.target_name}" else null
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Row(verticalAlignment = Alignment.CenterVertically) {
                                                    Text(
                                                        callee.target_name,
                                                        color = if (jni) colors.annotation else colors.textPrimary,
                                                        fontFamily = LocalCodeFontFamily.current,
                                                        fontSize = 11.5.sp,
                                                        fontWeight = if (jni) FontWeight.Normal else FontWeight.Bold,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis,
                                                        modifier = Modifier.weight(1f)
                                                    )
                                                    if (callee.call_count > 1) {
                                                        Spacer(Modifier.width(10.dp))
                                                        Text(
                                                            "${callee.call_count}x",
                                                            color = colors.address,
                                                            fontSize = 10.sp,
                                                            fontWeight = FontWeight.Bold
                                                        )
                                                    }
                                                }
                                                if (reachable) {
                                                    Row(
                                                        verticalAlignment = Alignment.CenterVertically,
                                                        modifier = Modifier.fillMaxWidth()
                                                    ) {
                                                        Text(
                                                            "0x${"%08X".format(callee.target_address)}",
                                                            color = colors.address,
                                                            fontFamily = LocalCodeFontFamily.current,
                                                            fontSize = 10.sp,
                                                            maxLines = 1,
                                                            softWrap = false
                                                        )
                                                        Spacer(Modifier.width(10.dp))
                                                        Text(
                                                            callee.instruction,
                                                            color = colors.textSecondary,
                                                            fontFamily = LocalCodeFontFamily.current,
                                                            fontSize = 10.sp,
                                                            maxLines = 2,
                                                            overflow = TextOverflow.Ellipsis
                                                        )
                                                    }
                                                } else {
                                                    Text(
                                                        callee.instruction,
                                                        color = colors.textSecondary,
                                                        fontFamily = LocalCodeFontFamily.current,
                                                        fontSize = 10.sp,
                                                        maxLines = 2,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        DialogFooter {
                            DialogCloseButton(onClick = { showHierarchyDialog = false })
                        }
                    }
                }
            }
        }

        if (showTraceDialog) {
            AlertDialog(onDismissRequest = { showTraceDialog = false }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 6.dp).heightIn(max = dialogMaxHeight())
                ) {
                    Column(modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
                        Column(Modifier.fillMaxWidth()) {
                            Text(
                                text = tr("Trace Value"),
                                color = colors.primary,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Bold,
                                lineHeight = 20.sp
                            )
                            Text(
                                text = traceReport.function_name.ifBlank {
                                    "0x${"%08X".format(traceReport.function_address)}"
                                },
                                color = colors.textSecondary,
                                fontFamily = LocalCodeFontFamily.current,
                                fontSize = 10.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }

                        if (traceReport.registers.isNotEmpty()) {
                            Spacer(Modifier.height(10.dp))
                            FlowRow(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                traceReport.registers.forEach { reg ->
                                    ChoiceChip(
                                        label = reg,
                                        selected = reg == traceTarget,
                                        onClick = { if (reg != traceTarget) runTrace(reg) }
                                    )
                                }
                            }
                        }

                        Spacer(Modifier.height(10.dp))

                        val traceError = traceReport.error
                        if (traceError != null) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(colors.card, RoundedCornerShape(8.dp))
                                    .padding(12.dp)
                            ) {
                                Text(
                                    text = traceError,
                                    color = colors.textSecondary,
                                    fontSize = 12.sp,
                                    lineHeight = 17.sp
                                )
                            }
                        } else {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(colors.card, RoundedCornerShape(8.dp))
                                    .padding(10.dp)
                            ) {
                                Eyebrow("ORIGIN")
                                Spacer(Modifier.height(3.dp))
                                Text(
                                    text = traceReport.origin,
                                    color = colors.textPrimary,
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = 11.5.sp,
                                    lineHeight = 16.sp
                                )
                            }

                            Spacer(Modifier.height(10.dp))

                            if (traceReport.steps.isEmpty()) {
                                Box(
                                    modifier = Modifier.fillMaxWidth().padding(vertical = 20.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        "The value is written here and used nowhere else.",
                                        color = colors.textSecondary,
                                        fontSize = 12.sp
                                    )
                                }
                            } else {
                                LazyColumn(
                                    modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
                                    flingBehavior = rememberMomentumFlingBehavior(),
                                    verticalArrangement = Arrangement.spacedBy(2.dp)
                                ) {
                                    items(traceReport.steps) { step ->
                                        FlatRow(
                                            onClick = {
                                                viewModel.selectFunction(
                                                    step.address,
                                                    "sub_${"%08X".format(step.address)}"
                                                )
                                                showTraceDialog = false
                                            },
                                            onClickLabel = "Jump to 0x${"%08X".format(step.address)}"
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Row(verticalAlignment = Alignment.CenterVertically) {
                                                    MetaChip(
                                                        traceRoleLabel(step.role),
                                                        tone = traceRoleTone(step.role)
                                                    )
                                                    Spacer(Modifier.width(8.dp))
                                                    Text(
                                                        text = "0x${"%08X".format(step.address)}",
                                                        color = colors.address,
                                                        fontFamily = LocalCodeFontFamily.current,
                                                        fontSize = 10.sp,
                                                        maxLines = 1
                                                    )
                                                }
                                                Spacer(Modifier.height(2.dp))
                                                Text(
                                                    text = step.instruction,
                                                    color = colors.textPrimary,
                                                    fontFamily = LocalCodeFontFamily.current,
                                                    fontSize = 11.5.sp,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                                Text(
                                                    text = step.note,
                                                    color = colors.textSecondary,
                                                    fontFamily = LocalCodeFontFamily.current,
                                                    fontSize = 10.sp,
                                                    maxLines = 2,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        DialogFooter {
                            DialogCloseButton(onClick = { showTraceDialog = false })
                        }
                    }
                }
            }
        }

        if (showFridaDialog) {
            AlertDialog(onDismissRequest = { showFridaDialog = false }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp).heightIn(max = dialogMaxHeight())
                ) {
                    Column(modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
                        Text(tr("Frida Hook Script"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(8.dp))
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .weight(1f, fill = false)
                                .background(colors.card, RoundedCornerShape(8.dp))
                                .padding(10.dp)
                                .verticalScroll(rememberScrollState(), flingBehavior = rememberMomentumFlingBehavior())
                        ) {
                            SelectionContainer {
                                Text(
                                    text = fridaCode,
                                    color = colors.operands,
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = 11.sp,
                                    lineHeight = 16.sp
                                )
                            }
                        }
                        DialogFooter {
                            DialogSecondaryButton(label = "Close", onClick = { showFridaDialog = false })
                            Spacer(Modifier.width(8.dp))
                            DialogPrimaryButton(
                                label = "Copy Script",
                                onClick = {
                                    clipboardManager.setText(AnnotatedString(fridaCode))
                                    Toast.makeText(context, "Copied Frida script to clipboard", Toast.LENGTH_SHORT).show()
                                    showFridaDialog = false
                                }
                            )
                        }
                    }
                }
            }
        }

        if (showRenameDialog) {
            AlertDialog(onDismissRequest = { showRenameDialog = false }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp).heightIn(max = dialogMaxHeight())
                ) {
                    Column(modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
                        Text(tr("Rename Function"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(4.dp))
                        Text(tr("Enter new name for %s:", "0x" + "%08X".format(functionAddr)), color = colors.textSecondary, fontSize = 11.sp)
                        Spacer(Modifier.height(8.dp))
                        OutlinedTextField(
                            value = renameInput,
                            onValueChange = { renameInput = it },
                            label = { Text(tr("Function Name")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = colors.primary,
                                unfocusedBorderColor = colors.border,
                                focusedTextColor = colors.textPrimary,
                                unfocusedTextColor = colors.textPrimary
                            )
                        )
                        DialogFooter {
                            DialogSecondaryButton(label = "Cancel", onClick = { showRenameDialog = false })
                            Spacer(Modifier.width(8.dp))
                            DialogPrimaryButton(
                                label = "Save",
                                onClick = {
                                    val newName = renameInput.trim()
                                    if (newName.isNotEmpty()) {
                                        viewModel.renameFunction(functionAddr, newName) { ok ->
                                            Toast.makeText(context, if (ok) "Function renamed" else "Rename failed", Toast.LENGTH_SHORT).show()
                                        }
                                        showRenameDialog = false
                                    }
                                }
                            )
                        }
                    }
                }
            }
        }

        // Patch propagation review.
        if (showPropagateDialog) {
            PropagationReviewDialog(
                viewModel = viewModel,
                seedAddr = propagateInsnAddr,
                seedLabel = propagateSeedLabel,
                onDismiss = { showPropagateDialog = false }
            )
        }

        val runs by viewModel.emulationRuns.runs.collectAsState()
        if (showEmulateDialog) {
            AlertDialog(onDismissRequest = { if (!emulateRunning) showEmulateDialog = false }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp).heightIn(max = dialogMaxHeight())
                ) {
                    EmulationPanel(
                        address = functionAddr,
                        name = shortTitle,
                        arch = elfInfo?.emuArch ?: EmuArch.UNKNOWN,
                        constructorName = elfInfo?.constructorFor(functionAddr)?.displayName,
                        emulate = viewModel::emulateFunction,
                        runs = runs.filter { it.function == functionAddr },
                        onRunDone = { form, withObject, report -> viewModel.keepRun(functionAddr, form, withObject, report) },
                        onForgetRun = viewModel::removeRun,
                        app = origin?.app,
                        pathToOffset = viewModel::pathToOffset,
                        onRunningChange = { emulateRunning = it },
                        onCancel = { viewModel.cancelEmulation() },
                        onClose = { showEmulateDialog = false },
                        onOpenTrace = { addr, sym ->
                            showEmulateDialog = false
                            viewModel.selectFunction(addr, sym ?: "0x${addr.toString(16)}")
                            viewModel.codeSubTab.value = 0
                        },
                        pinnedChrome = true,
                        modifier = Modifier
                            .padding(16.dp)
                            .heightIn(max = dialogMaxHeight(0.66f, 460.dp))
                    )
                }
            }
        }

        AssembleDialog(
            state = editor,
            onEdit = viewModel.instructionEditor::edit,
            onApply = {
                viewModel.instructionEditor.applying()
                viewModel.assemblePatch(editor.address, editor.text) { res ->
                    if (res.success) {
                        viewModel.instructionEditor.hide()
                        toast("Patched ${res.patched_bytes.size} bytes")
                    } else {
                        viewModel.instructionEditor.refused(res.error ?: "The patch failed")
                    }
                }
            },
            onHide = viewModel.instructionEditor::hide
        )
    }
}

/**
 * A hook script for [address] in [moduleName], using calls Frida 17 has (the
 * static `Module.findBaseAddress` family is gone). [thumb] sets the low bit
 * Frida wants for ARM32 Thumb code; without it the hook breaks the target.
 */
internal fun generateFridaHook(moduleName: String, funcName: String, address: Long, thumb: Boolean = false): String {
    val cleanMod = if (moduleName.endsWith(".so")) moduleName else "$moduleName.so"
    val cleanName = funcName.ifEmpty { "sub_${"%08X".format(address)}" }.replace('\n', ' ').replace('\r', ' ')
    val offset = "0x${"%X".format(address)}"
    val target = if (thumb) "lib.base.add($offset).add(1); // odd address: Thumb code" else "lib.base.add($offset);"
    return """
// ELFTrace Frida hook (Frida 17 or later): $cleanName
var moduleName = ${jsString(cleanMod)};
var name = ${jsString(cleanName)};
var lib = Process.findModuleByName(moduleName);

if (lib) {
    var target = $target
    Interceptor.attach(target, {
        onEnter: function (args) {
            console.log("\n[+] Called " + name + " at " + target);
            console.log("    Caller: " + this.returnAddress);
            console.log("    Arg 0:  " + args[0]);
            console.log("    Arg 1:  " + args[1]);
        },
        onLeave: function (retval) {
            console.log("    Return: " + retval);
            // retval.replace(1);
        }
    });
    console.log("[*] Attached hook to " + name + " at " + target);
} else {
    console.log("[-] Module " + moduleName + " is not loaded yet.");
}
    """.trimIndent()
}

/** [text] as a quoted JavaScript string: symbol names may hold quotes and backslashes. */
private fun jsString(text: String): String = GsonBuilder().disableHtmlEscaping().create().toJson(text)

/** Whether [address] is ARM32 Thumb code, going by the symbol it falls under. */
internal fun isThumbCode(info: ElfInfo?, address: Long): Boolean =
    info?.e_machine == 40 && info.syms.filter { it.value in 1..address }.maxByOrNull { it.value }?.thumb == true

internal fun isReturnInstruction(mnemonic: String, operands: String): Boolean {
    val m = mnemonic.trim().lowercase()
    val ops = operands.trim().lowercase().filterNot { it.isWhitespace() }
    return when {
        m == "ret" || m == "retq" || m == "retn" -> true
        m == "bx" -> ops == "lr"
        m == "mov" -> ops == "pc,lr"
        m == "pop" -> ops.split(',').any { it.trim('{', '}') == "pc" }
        else -> false
    }
}

/**
 * The four arch-independent patch presets, always in this order and on every
 * instruction. On a return site they rewrite the epilogue; anywhere else they
 * plant an early return, which is how a function is force-returned from a
 * branch target mid-body.
 */
@Suppress("UNUSED_PARAMETER")
internal fun patchPresetsFor(isReturn: Boolean): List<Pair<Int, String>> =
    listOf(1 to "NOP", 3 to "False", 2 to "True", 4 to "Void")

/** One item in the instruction dialog's action grid. */
internal class SheetAction(
    val label: String,
    val icon: ImageVector,
    val tint: Color? = null,
    val enabled: Boolean = true,
    val onClick: () -> Unit
)

/** A 3-column (or 2-column) grid of equal-width action tiles in the dialog. */
@Composable
internal fun SheetActionGrid(
    actions: List<SheetAction>,
    columns: Int,
    tileHeight: Dp = 44.dp,
    inline: Boolean = false
) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        actions.chunked(columns).forEach { rowActions ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                rowActions.forEach { action ->
                    SheetActionTile(
                        label = action.label,
                        icon = action.icon,
                        onClick = action.onClick,
                        modifier = Modifier.weight(1f),
                        tint = action.tint,
                        enabled = action.enabled,
                        height = tileHeight,
                        inline = inline
                    )
                }
                repeat(columns - rowActions.size) { Spacer(Modifier.weight(1f)) }
            }
        }
    }
}

/**
 * The four patch presets as four separate 9 dp semi-boxes with a 6 dp gutter,
 * so a mis-tap never lands on the neighbour's half of a shared segmented bar.
 * Split out of the sheet so the JVM render test can draw the real control.
 */
@Composable
internal fun InstructionPatchBar(
    presets: List<Pair<Int, String>>,
    onPatch: (Int, String) -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalELFTraceColors.current
    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        presets.forEach { (type, label) ->
            Box(
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 38.dp)
                    .clip(RoundedCornerShape(9.dp))
                    .background(colors.card, RoundedCornerShape(9.dp))
                    .clickable(role = Role.Button) { onPatch(type, label) }
                    .testTag("patch-$label"),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    label,
                    color = colors.textPrimary,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 11.sp,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }
    }
}

private fun parseBranchTarget(mnemonic: String, opStr: String): Long? {
    val branch = mnemonic.startsWith('b') ||
        mnemonic.startsWith("cb") ||
        mnemonic.startsWith("tb") ||
        mnemonic.startsWith('j') ||
        mnemonic == "call"
    if (branch) {
        for (part in opStr.split(',')) {
            val trimmed = part.trim().trimStart('#')
            if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
                try {
                    return trimmed.substring(2).toLong(16)
                } catch (_: Exception) {}
            } else {
                try {
                    val addr = trimmed.toLong(16)
                    if (addr > 0x1000) return addr
                } catch (_: Exception) {}
            }
        }
    }
    return null
}

/**
 * Patch Propagation review dialog.
 *
 * Dry-run on open (nothing written) -> list every candidate / skip with a
 * checkbox -> "Apply N" re-runs propagation for the confirmed subset.
 */

@Composable
private fun PropagationReviewDialog(
    viewModel: ELFTraceViewModel,
    seedAddr: Long,
    seedLabel: String,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    var report by remember { mutableStateOf<PatchPropagationReport?>(null) }
    var loading by remember { mutableStateOf(true) }
    var selected by remember { mutableStateOf<Set<Long>>(emptySet()) }

    // Exact Clone propagation only. Caller discovery is already covered by
    // the Hierarchy/XREF view, so a separate "Callers" mode here would be
    // redundant; Exact Clones is the unique capability (finding inline-
    // duplicated bodies that XREF cannot see).
    val mode = 1
    var patchValue by remember { mutableStateOf("nop") }

    LaunchedEffect(seedAddr, patchValue) {
        loading = true
        viewModel.propagatePatch(seedAddr, mode, "quick", patchValue, dryRun = true) { r ->
            report = r
            selected = r.entries.filter { it.status == "candidate" }.map { it.address }.toSet()
            loading = false
        }
    }

    AlertDialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surface,
            border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp).heightIn(max = dialogMaxHeight())
        ) {
            Column(modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
                Text(
                    tr("Propagate Patch"),
                    color = colors.primary, fontWeight = FontWeight.Bold, fontSize = 15.sp
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    "Seed 0x" + "%08X".format(seedAddr) + "  (" + seedLabel + ")",
                    color = colors.address, fontFamily = LocalCodeFontFamily.current, fontSize = 11.sp
                )
                Spacer(Modifier.height(6.dp))

                // Scope is fixed to Exact Clones (see rationale above).
                Text(
                    tr("Scope: Exact Clones"),
                    color = colors.textSecondary, fontSize = 10.sp
                )
                Spacer(Modifier.height(6.dp))

                // Patch selector. The four chips say what the patch does, so no
                // "Patch" caption is needed above them.
                Row {
                    listOf("nop" to "NOP", "ret_true" to "True", "ret_false" to "False", "ret_void" to "Void").forEach { (v, label) ->
                        SelectableChip(
                            label = label,
                            selected = patchValue == v,
                            onClick = { patchValue = v },
                            fontSize = 10.sp
                        )
                        Spacer(Modifier.width(6.dp))
                    }
                }
                Spacer(Modifier.height(8.dp))
                val r = report
                when {
                    loading -> Text("Scanning for matches\u2026", color = colors.textSecondary, fontSize = 12.sp)
                    r == null -> Text(tr("No report"), color = colors.textSecondary, fontSize = 12.sp)
                    r.error != null -> Text(tr("Error: ") + r.error, color = Color(0xFFFF6B6B), fontSize = 12.sp)
                    r.total_candidates == 0 -> Text(
                        "No other matches found. This function may not be inlined elsewhere.",
                        color = colors.textSecondary, fontSize = 12.sp
                    )
                    else -> {
                        Text(
                            "" + r.total_candidates + " found, " + r.skipped + " skipped" +
                                (if (r.truncated) " (capped)" else ""),
                            color = colors.textSecondary, fontSize = 12.sp
                        )
                        Spacer(Modifier.height(6.dp))
                        LazyColumn(modifier = Modifier.fillMaxWidth().weight(1f, fill = false)) {
                            items(r.entries) { e ->
                                val isCandidate = e.status == "candidate"
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Checkbox(
                                        checked = selected.contains(e.address),
                                        enabled = isCandidate,
                                        onCheckedChange = { on ->
                                            selected = if (on) selected + e.address else selected - e.address
                                        }
                                    )
                                    Column {
                                        Text(
                                            "0x" + "%08X".format(e.address),
                                            color = if (isCandidate) colors.primary else colors.textSecondary,
                                            fontFamily = LocalCodeFontFamily.current, fontSize = 11.sp
                                        )
                                        if (!isCandidate && e.reason != null) {
                                            Text(e.reason, color = colors.textSecondary, fontSize = 9.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                // Buttons live INSIDE the content column so the M3 AlertDialog
                // does not reserve a separate bottom area (which produced large
                // empty gaps when the result was a single short line).
                Spacer(Modifier.height(12.dp))
                DialogFooter {
                    DialogSecondaryButton(label = "Cancel", onClick = onDismiss)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(
                        label = if (selected.isEmpty()) "Apply" else "Apply ${selected.size}",
                        enabled = !loading && selected.isNotEmpty(),
                        onClick = {
                            viewModel.propagatePatch(seedAddr, mode, "quick", patchValue, dryRun = false) { applied ->
                                if (applied.error != null) {
                                    Toast.makeText(context, "Error: " + applied.error, Toast.LENGTH_LONG).show()
                                } else {
                                    Toast.makeText(
                                        context,
                                        "Applied " + applied.applied + ", skipped " + applied.skipped,
                                        Toast.LENGTH_SHORT
                                    ).show()
                                }
                                onDismiss()
                            }
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun ActionPill(
    label: String,
    icon: ImageVector,
    modifier: Modifier,
    onClick: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Button(
        onClick = onClick,
        colors = ButtonDefaults.buttonColors(
            // Borderless surface chip, like the Hex and Plugins action bars.
            containerColor = colors.surface,
            contentColor = colors.primary
        ),
        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
        shape = RoundedCornerShape(10.dp),
        modifier = modifier
    ) {
        Icon(icon, contentDescription = null, modifier = Modifier.size(14.dp))
        Spacer(Modifier.width(6.dp))
        Text(
            tr(label),
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 0.2.sp,
            maxLines = 1
        )
    }
}

/** First register operand of an instruction (`x0`…`x30`, `wN`, `sp`), for
 *  seeding the value trace from whatever the row shows. */
private fun firstRegisterOperand(ins: Instruction?): String? {
    val operands = ins?.op_str ?: return null
    for (token in operands.split(',', ' ', '!', '[', ']', '{', '}')) {
        val t = token.trim().trimStart('#').lowercase()
        if (t == "sp") return "sp"
        if (t.length in 2..3 && (t[0] == 'x' || t[0] == 'w' || t[0] == 'r') && t.drop(1).all { it.isDigit() }) {
            return t
        }
    }
    return null
}

private fun traceRoleLabel(role: String): String = when (role) {
    "origin" -> "ORIGIN"
    "modify" -> "MODIFY"
    "use" -> "USE"
    "call_arg" -> "CALL"
    "return" -> "RETURN"
    else -> role.uppercase()
}

private fun traceRoleTone(role: String): MetaTone = when (role) {
    "origin" -> MetaTone.Action
    "call_arg", "return" -> MetaTone.Annotation
    else -> MetaTone.Muted
}
