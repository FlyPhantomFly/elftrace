package io.elftrace.app.ui.screens

import android.content.Context
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.widget.EditText
import android.widget.ScrollView
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.AccountTree
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.TextFields
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.graphics.ColorUtils
import androidx.core.graphics.drawable.DrawableCompat
import androidx.core.view.WindowCompat
import androidx.core.widget.addTextChangedListener
import io.elftrace.app.core.models.HermesDisassembly
import io.elftrace.app.core.models.HermesFunction
import io.elftrace.app.core.models.HermesFunctionCalls
import io.elftrace.app.core.models.HermesFunctionRef
import io.elftrace.app.core.models.HermesHexPage
import io.elftrace.app.core.models.HermesRow
import io.elftrace.app.core.models.HermesString
import io.elftrace.app.core.models.HermesStringXref
import io.elftrace.app.ui.components.CODE_FONT_SCALE_CAP
import io.elftrace.app.ui.components.ClampedCodeFontScale
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.ELFTraceViewModel.SaveOutcome
import kotlinx.coroutines.delay
import kotlin.math.roundToInt

/**
 * Hermes bytecode in the Code tab: the selected function's HASM, with a patch
 * sheet that assembles edits back into the bundle.
 *
 * HASM is a list of instructions decoded out of the function body, so it uses
 * the disassembly row shape: offset, mnemonic, operands. Nothing here refers to
 * an ELF address or an emulator, which is why it is its own screen.
 */
@Composable
fun HermesDisasmScreen(viewModel: ELFTraceViewModel) {
    val colors = LocalELFTraceColors.current
    val summary by viewModel.hermesSummary.collectAsState()
    val selected by viewModel.hermesSelected.collectAsState()
    val disasm by viewModel.hermesDisasm.collectAsState()
    val busy by viewModel.hermesBusy.collectAsState()
    val fn = selected
    var decompileSeconds by remember { mutableStateOf(0) }
    LaunchedEffect(busy, fn?.id) {
        if (busy) {
            decompileSeconds = 0
            while (true) {
                kotlinx.coroutines.delay(1000)
                decompileSeconds += 1
            }
        }
    }
    val calls by viewModel.hermesCalls.collectAsState()
    val callsBusy by viewModel.hermesCallsBusy.collectAsState()
    val navHistory by viewModel.hermesNavHistory.collectAsState()
    val context = LocalContext.current
    var editing by remember { mutableStateOf(false) }
    var editingRow by remember { mutableStateOf<HermesRow?>(null) }
    var patchingString by remember { mutableStateOf(false) }

    val dis = disasm

    Column(modifier = Modifier.fillMaxSize()) {
        if (summary == null) {
            Column(modifier = Modifier.padding(12.dp)) {
                Eyebrow("NO BUNDLE")
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Open a .bundle or .hbc file in Files to read its functions.",
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
            }
            return@Column
        }

        // Header: the function identity and its Calls sheet, then the
        // document-level actions on their own row.
        Column(modifier = Modifier.fillMaxWidth().padding(start = 12.dp, end = 12.dp, top = 8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (navHistory.isNotEmpty()) {
                    IconButton(
                        onClick = { viewModel.navigateBackHermes() },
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
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = fn?.name?.ifBlank { "fn_${fn.id}" } ?: "No function selected",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = fn?.let {
                            "fn #${it.id}  ${plural(it.paramCount, "param")}  ${plural(it.registers, "reg")}  ${it.size} B"
                        } ?: summary?.file.orEmpty(),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = colors.textSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                if (fn != null) {
                    Spacer(Modifier.width(10.dp))
                    // The Calls sheet is a property of one function, so it sits
                    // with the identity, not with the document actions below.
                    HermesAction(
                        label = "Calls",
                        icon = Icons.Default.AccountTree,
                        enabled = !busy,
                        onClick = { viewModel.loadHermesCalls(fn.id) }
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            HermesCodeActionRow(
                canEdit = fn != null && dis != null && !busy,
                busy = busy,
                onEdit = { editing = true },
                onPatchString = { patchingString = true },
                onExport = {
                    viewModel.exportHermesBundle(context) { outcome ->
                        when (outcome) {
                            is SaveOutcome.Public ->
                                Toast.makeText(context, "Saved to ${outcome.path}", Toast.LENGTH_LONG).show()
                            SaveOutcome.Failed ->
                                Toast.makeText(context, "Failed to export bundle", Toast.LENGTH_SHORT).show()
                        }
                    }
                }
            )
        }
        Spacer(Modifier.height(6.dp))

        when {
            dis != null -> ClampedCodeFontScale {
                SelectionContainer(modifier = Modifier.fillMaxSize()) {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        flingBehavior = rememberMomentumFlingBehavior(),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        items(items = dis.rows, key = { it.offset }, contentType = { "hasm" }) { row ->
                            HermesInstructionRow(base = dis.baseOffset, row = row) { editingRow = row }
                        }

                    }
                }
            }

            busy -> Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    CircularProgressIndicator(color = colors.primary, modifier = Modifier.size(24.dp))
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Decompiling · ${decompileSeconds}s",
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )
                    Spacer(Modifier.height(8.dp))
                    TextButton(onClick = { viewModel.cancelHermesDecompile() }) {
                        Text("Cancel", color = colors.primary, fontSize = 12.sp)
                    }
                }
            }

            else -> Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 24.dp)) {
                Eyebrow("NO FUNCTION")
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Pick a function in Files to read its bytecode.",
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
            }
        }
    }

    if (editing && fn != null && dis != null) {
        HermesPatchEditor(
            function = fn,
            disassembly = dis,
            busy = busy,
            onApply = { hasm, onResult -> viewModel.patchHermesFunction(fn.id, hasm, onResult) },
            onDismiss = { editing = false }
        )
    }

    val editRow = editingRow
    if (editRow != null && fn != null && dis != null) {
        HermesInstructionEditor(
            function = fn,
            disassembly = dis,
            row = editRow,
            busy = busy,
            onApply = { hasm, onResult -> viewModel.patchHermesFunction(fn.id, hasm, onResult) },
            onDismiss = { editingRow = null }
        )
    }

    if (patchingString) {
        HermesStringPatchSheet(viewModel = viewModel, onDismiss = { patchingString = false })
    }

    calls?.let { open ->
        HermesFunctionCallsDialog(
            calls = open,
            scanning = callsBusy,
            onDismiss = { viewModel.clearHermesCalls() },
            onJump = { viewModel.openHermesCall(it) }
        )
    }
}

/** One HASM instruction: offset, mnemonic, operands; tap edits that one line. */
@Composable
private fun HermesInstructionRow(base: Long, row: HermesRow, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(4.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 6.dp, vertical = 5.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = "0x${"%08X".format(base + row.offset)}",
            color = colors.address,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            modifier = Modifier.width(92.dp)
        )
        Text(
            text = row.mnemonic,
            color = colors.mnemonic,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.width(152.dp)
        )
        Spacer(Modifier.width(8.dp))
        // No line cap: a long operand or string literal wraps instead of being
        // cut off, like the ELF Disasm rows.
        Text(
            text = row.operands,
            color = colors.operands,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            modifier = Modifier.weight(1f)
        )
    }
}

/**
 * The window of the dialog the current content is drawn in, or null outside a
 * dialog. Must be called from inside the dialog's content: an activity view has
 * no dialog above it, and resolving from there silently returns null.
 */
@Composable
private fun rememberDialogWindow(): Window? {
    val view = LocalView.current
    return remember(view) { view.dialogWindow() }
}

/** Walk up from [this] view to the dialog that owns it, if any. */
internal fun View.dialogWindow(): Window? {
    var current: View? = this
    while (current != null) {
        if (current is DialogWindowProvider) return current.window
        current = current.parent as? View
    }
    return null
}

/**
 * The platform text field for HASM: monospace, multi-line, no suggestions.
 *
 * Soft-wrapped on purpose. HASM rows can be long, and a wrapped line keeps its
 * offset visible at the start instead of forcing a sideways scroll to read an
 * operand; the field is still one `android.text.Layout`, so wrapping does not
 * reintroduce the per-line cost that made the Compose text field ANR.
 */
internal fun hasmEditorView(
    context: Context,
    textColor: Int,
    accentColor: Int,
    paddingPx: Int,
    initial: String,
    onTextChanged: (String) -> Unit
): EditText = EditText(context).apply {
    background = null
    typeface = Typeface.MONOSPACE
    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
    setTextColor(textColor)
    tintCaretAndHandles(context, accentColor)
    gravity = Gravity.TOP or Gravity.START
    inputType = InputType.TYPE_CLASS_TEXT or
        InputType.TYPE_TEXT_FLAG_MULTI_LINE or
        InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
    isSingleLine = false
    setHorizontallyScrolling(false)
    isHorizontalScrollBarEnabled = false
    setPadding(paddingPx, paddingPx, paddingPx, paddingPx)
    setText(initial)
    setSelection(0)
    post { scrollTo(0, 0) }
    addTextChangedListener(afterTextChanged = { edited -> onTextChanged(edited?.toString().orEmpty()) })
}

/**
 * Paint the caret, the two selection handles and the band behind a selection in
 * [accentColor], so the editor matches the String Table and the rest of the app
 * instead of keeping the platform's default cursor. Cursor and handles are
 * public setters only from API 29; older releases keep the theme drawables and
 * still get the accent selection band.
 */
internal fun EditText.tintCaretAndHandles(context: Context, accentColor: Int) {
    highlightColor = ColorUtils.setAlphaComponent(accentColor, (0.25f * 255).roundToInt())
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
    // mutate(): the theme's drawables are shared, and tinting one in place would
    // repaint every other field in the process.
    val caret = textCursorDrawable?.mutate()?.withAccentTint(accentColor)
        ?: GradientDrawable().apply {
            setColor(accentColor)
            cornerRadius = context.resources.displayMetrics.density
            setSize((2 * context.resources.displayMetrics.density).roundToInt(), -1)
        }
    setTextCursorDrawable(caret)
    textSelectHandle?.let { setTextSelectHandle(it.mutate().withAccentTint(accentColor)) }
    textSelectHandleLeft?.let { setTextSelectHandleLeft(it.mutate().withAccentTint(accentColor)) }
    textSelectHandleRight?.let { setTextSelectHandleRight(it.mutate().withAccentTint(accentColor)) }
}

private fun Drawable.withAccentTint(accentColor: Int): Drawable = apply {
    DrawableCompat.setTint(this, accentColor)
}

/**
 * The HASM editor as a platform [ScrollView] around [hasmEditorView].
 *
 * EditText scrolls itself by dragging its own scroller, which has no fling
 * inside a dialog and reads as a sticky drag next to the Decompile and Files
 * lists. A ScrollView flings like those lists; the field inside is measured to
 * its text (`WRAP_CONTENT`) and told not to scroll, so it has no scroll range
 * of its own and never takes the vertical drag away from the parent.
 */
internal fun hasmEditorPane(
    context: Context,
    textColor: Int,
    accentColor: Int,
    paddingPx: Int,
    initial: String,
    onTextChanged: (String) -> Unit
): ScrollView {
    val field = hasmEditorView(context, textColor, accentColor, paddingPx, initial, onTextChanged).apply {
        isVerticalScrollBarEnabled = false
        overScrollMode = View.OVER_SCROLL_NEVER
    }
    return ScrollView(context).apply {
        isFillViewport = true
        isNestedScrollingEnabled = true
        isVerticalScrollBarEnabled = false
        overScrollMode = View.OVER_SCROLL_NEVER
        addView(field, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
    }
}

/**
 * Whole-document editing is refused above these sizes. A ~50 KB function is
 * roughly 10k HASM lines and costs an ANR-scale layout on the main thread, so
 * the limit is set well below that and the per-instruction editor covers what
 * is left. Both numbers are counted on the untouched disassembly text.
 */
internal const val HASM_MAX_BYTES = 64 * 1024
internal const val HASM_MAX_LINES = 1_500

internal fun hasmBytes(hasm: String): Int = hasm.toByteArray(Charsets.UTF_8).size

/** Lines in [hasm]; a trailing newline does not start another line. */
internal fun hasmLines(hasm: String): Int =
    if (hasm.isEmpty()) 0 else hasm.count { it == '\n' } + if (hasm.endsWith('\n')) 0 else 1

internal fun hasmTooLarge(hasm: String): Boolean =
    hasmBytes(hasm) > HASM_MAX_BYTES || hasmLines(hasm) > HASM_MAX_LINES

/**
 * The offset token that opens a HASM line, or null for a comment or blank line.
 * Mirrors the engine's row parser (`parse_rows` in `hermes.rs`): first
 * whitespace-separated token, parsed as hex.
 */
private fun hasmLineOffset(line: String): Long? {
    val trimmed = line.trim()
    if (trimmed.isEmpty() || trimmed[0] == ';') return null
    val end = trimmed.indexOfFirst { it.isWhitespace() }
    if (end <= 0) return null
    val token = trimmed.substring(0, end)
    if (!token.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) return null
    return token.toLongOrNull(16)
}

/** The HASM line for [offset], if the disassembly has one. */
internal fun hasmLineAt(hasm: String, offset: Long): String? =
    hasm.split('\n').firstOrNull { hasmLineOffset(it) == offset }

/**
 * Replace the instruction at [offset] with [newLine], returning the whole
 * document, or null when no line carries that offset. Every other line is kept
 * byte for byte, so an edit of one instruction cannot disturb its neighbours.
 */
internal fun spliceHasmLine(hasm: String, offset: Long, newLine: String): String? {
    val replacement = newLine.trim()
    if (replacement.isEmpty()) return null
    val lines = hasm.split('\n').toMutableList()
    val index = lines.indexOfFirst { hasmLineOffset(it) == offset }
    if (index < 0) return null
    lines[index] = replacement
    return lines.joinToString("\n")
}

/**
 * Edit the whole function's HASM full screen. The top bar keeps Cancel and
 * Apply patch above the keyboard, so both actions stay in reach while typing;
 * the editor fills the rest of the screen and shrinks with the IME. The native
 * side re-parses the patched bundle before keeping it, so a refused edit leaves
 * the bundle exactly as it was.
 *
 * A document over [HASM_MAX_BYTES] or [HASM_MAX_LINES] is not mounted at all:
 * the platform `EditText` builds one `android.text.Layout`, but a ~10k line
 * document still costs the span/measure pass on the main thread on a phone, so
 * the huge case explains itself and points at the per-instruction editor
 * ([HermesInstructionEditor]) instead. The decision is taken once per function,
 * from the untouched [HermesDisassembly.hasm], so typing near the limit cannot
 * make the editor disappear mid-edit.
 */
@Composable
internal fun HermesPatchEditor(
    function: HermesFunction,
    disassembly: HermesDisassembly,
    busy: Boolean,
    onApply: (hasm: String, onResult: (String?) -> Unit) -> Unit,
    onDismiss: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    val currentToast = remember { mutableStateOf<Toast?>(null) }
    fun toast(text: String) {
        currentToast.value?.cancel()
        currentToast.value = Toast.makeText(context, text, Toast.LENGTH_SHORT).also { it.show() }
    }
    var hasm by remember(function.id) { mutableStateOf(disassembly.hasm) }
    var error by remember(function.id) { mutableStateOf<String?>(null) }
    val blocked = remember(function.id) { hasmTooLarge(disassembly.hasm) }

    Dialog(
        onDismissRequest = { if (!busy) onDismiss() },
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = !busy,
            decorFitsSystemWindows = false
        )
    ) {
        // The dialog is its own window, so the activity's bar-icon setting does
        // not reach it: without this the status bar keeps white icons over the
        // day-mode background and the clock disappears. The view has to be read
        // inside the content — read above the Dialog call, LocalView is the
        // activity's own view and there is no dialog window above it at all.
        val dialogWindow = rememberDialogWindow()
        SideEffect {
            dialogWindow?.let { window ->
                WindowCompat.getInsetsController(window, window.decorView).apply {
                    isAppearanceLightStatusBars = !colors.isDark
                    isAppearanceLightNavigationBars = !colors.isDark
                }
            }
        }
        Surface(modifier = Modifier.fillMaxSize(), color = colors.bg) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .statusBarsPadding()
                    .navigationBarsPadding()
                    .imePadding()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 16.dp, end = 10.dp, top = 6.dp, bottom = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    // Name left as the screen title, actions right: the same
                    // "Cancel | Primary" pairing every other dialog ends in,
                    // with the title taking the slack so a long name ellipsises
                    // instead of squeezing the buttons.
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .padding(end = 8.dp),
                        contentAlignment = Alignment.CenterStart
                    ) {
                        Text(
                            text = function.name.ifBlank { "fn_${function.id}" },
                            textAlign = TextAlign.Start,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    DialogSecondaryButton(
                        label = "Cancel",
                        onClick = { if (!busy) onDismiss() },
                        enabled = !busy
                    )
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(
                        label = "Apply Patch",
                        loading = busy,
                        onClick = {
                            onApply(hasm) { reason ->
                                if (reason == null) {
                                    toast("Patched ${function.name.ifBlank { "function" }}")
                                    onDismiss()
                                } else {
                                    error = reason
                                }
                            }
                        },
                        enabled = !busy && !blocked
                    )
                }

                val errorText = error
                if (errorText != null) {
                    Text(
                        text = errorText,
                        color = colors.fault,
                        fontSize = 10.5.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .padding(start = 16.dp, end = 10.dp, bottom = 6.dp)
                            .semantics { liveRegion = LiveRegionMode.Polite }
                    )
                }

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                        .padding(start = 10.dp, end = 10.dp, bottom = 10.dp)
                        .clip(RoundedCornerShape(9.dp))
                        .background(colors.card)
                        .border(
                            1.dp,
                            if (error != null) colors.fault else colors.border,
                            RoundedCornerShape(9.dp)
                        )
                ) {
                    if (blocked) {
                        // Never mount the editor for a document this size: the
                        // point is to keep the main thread free, and one
                        // instruction is what a decision point actually needs.
                        Column(modifier = Modifier.fillMaxSize().padding(10.dp)) {
                            Eyebrow("HASM TOO LARGE")
                            Spacer(Modifier.height(8.dp))
                            Text(
                                text = "${function.name.ifBlank { "fn_${function.id}" }} is " +
                                    "${hasmBytes(disassembly.hasm) / 1024} KB across " +
                                    "${plural(hasmLines(disassembly.hasm), "line")}.",
                                color = colors.textPrimary,
                                fontSize = 12.sp
                            )
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = "Editing it as one document is disabled above " +
                                    "${HASM_MAX_BYTES / 1024} KB or ${plural(HASM_MAX_LINES, "line")}. " +
                                    "Close this and tap the instruction you want to patch in Disasm.",
                                color = colors.textSecondary,
                                fontSize = 11.5.sp,
                                lineHeight = 16.sp
                            )
                        }
                    } else {
                        // A platform EditText inside a ScrollView, not a Compose text
                        // field: BasicTextField lays every line out through the
                        // Compose text stack, and EditText's own scroller cannot
                        // fling. The pane scrolls; the field just wraps.
                        val editorPad = with(LocalDensity.current) { 10.dp.roundToPx() }
                        AndroidView(
                            factory = { ctx ->
                                hasmEditorPane(
                                    context = ctx,
                                    textColor = colors.textPrimary.toArgb(),
                                    accentColor = colors.primary.toArgb(),
                                    paddingPx = editorPad,
                                    initial = hasm
                                ) { next ->
                                    if (next != hasm) {
                                        hasm = next
                                        error = null
                                    }
                                }
                            },
                            modifier = Modifier
                                .fillMaxSize()
                                .semantics { contentDescription = "HASM source" }
                        )
                    }
                }
            }
        }
    }
}

/**
 * Edit exactly one instruction, reached by tapping it in Disasm.
 *
 * A decision point is one line, and a 50 KB function has ~10k of them, so this
 * dialog is the answer to the whole-document editor's size guard: the edited
 * line is spliced back into [HermesDisassembly.hasm] at its offset and the
 * native side assembles and re-parses the whole function before keeping it, so
 * every other line keeps its bytes and a refused edit changes nothing.
 */
@Composable
internal fun HermesInstructionEditor(
    function: HermesFunction,
    disassembly: HermesDisassembly,
    row: HermesRow,
    busy: Boolean,
    onApply: (hasm: String, onResult: (String?) -> Unit) -> Unit,
    onDismiss: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    val original = remember(disassembly.hasm, row.offset) { hasmLineAt(disassembly.hasm, row.offset) }
    var line by remember(row.offset) {
        mutableStateOf(original?.trim() ?: "${row.mnemonic} ${row.operands}".trim())
    }
    var error by remember(row.offset) { mutableStateOf<String?>(null) }
    val address = "0x%08X".format(disassembly.baseOffset + row.offset)

    Dialog(
        onDismissRequest = { if (!busy) onDismiss() },
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = !busy,
            decorFitsSystemWindows = false
        )
    ) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = colors.surface,
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 24.dp)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)
            ) {
                Text("Edit Instruction", color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(4.dp))
                Text(
                    "$address · ${function.name.ifBlank { "fn_${function.id}" }}",
                    color = colors.textSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(10.dp))
                HermesInstructionField(
                    value = line,
                    isError = error != null,
                    onChange = {
                        line = it
                        error = null
                    }
                )
                val errorText = error
                if (errorText != null) {
                    Spacer(Modifier.height(6.dp))
                    Text(text = errorText, color = colors.fault, fontSize = 12.sp)
                }
                DialogFooter {
                    DialogSecondaryButton(label = "Close", onClick = onDismiss, enabled = !busy)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(
                        label = "Apply Patch",
                        enabled = !busy && line.isNotBlank(),
                        onClick = {
                            val patched = spliceHasmLine(disassembly.hasm, row.offset, line)
                            if (patched == null) {
                                error = "No HASM line carries $address"
                            } else {
                                onApply(patched) { reason ->
                                    if (reason == null) {
                                        onDismiss()
                                    } else {
                                        error = reason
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

/** One HASM instruction line: monospace, single line, no suggestions. */
@Composable
internal fun HermesInstructionField(
    value: String,
    isError: Boolean,
    onChange: (String) -> Unit
) {
    val colors = LocalELFTraceColors.current
    BasicTextField(
        value = value,
        onValueChange = onChange,
        singleLine = true,
        textStyle = TextStyle(
            color = colors.textPrimary,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp
        ),
        cursorBrush = SolidColor(colors.primary),
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 44.dp)
            .clip(RoundedCornerShape(9.dp))
            .background(colors.card)
            .border(
                1.dp,
                if (isError) colors.fault else colors.border,
                RoundedCornerShape(9.dp)
            )
            .padding(horizontal = 10.dp, vertical = 12.dp)
            .semantics { contentDescription = "Instruction line" }
    )
}

/**
 * Patch the in-place string table. Strings carry module names, property keys
 * and literals, so editing one changes a label without touching any function
 * body. The native side re-parses the patched buffer before keeping it, the
 * same guard the HASM sheet relies on.
 */
@Composable
private fun HermesStringPatchSheet(viewModel: ELFTraceViewModel, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    val currentToast = remember { mutableStateOf<Toast?>(null) }
    fun toast(text: String) {
        currentToast.value?.cancel()
        currentToast.value = Toast.makeText(context, text, Toast.LENGTH_SHORT).also { it.show() }
    }
    val busy by viewModel.hermesBusy.collectAsState()
    val rows by viewModel.hermesStrings.collectAsState()
    val total by viewModel.hermesStringTotal.collectAsState()
    var query by remember { mutableStateOf("") }
    var picked by remember { mutableStateOf<HermesString?>(null) }
    var text by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    // The native side owns the filter, so each change is a decode over the
    // table; a short debounce keeps typing smooth on large bundles.
    LaunchedEffect(query) {
        delay(180)
        viewModel.loadHermesStrings(query)
    }

    // A centered card, not a bottom sheet: the keyboard lifts a dialog instead
    // of covering it, so all four 20 dp corners stay visible and the action row
    // never sits under the IME.
    Dialog(
        onDismissRequest = { if (!busy) onDismiss() },
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = !busy,
            decorFitsSystemWindows = false
        )
    ) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .imePadding()
                .padding(horizontal = 22.dp, vertical = 20.dp),
            contentAlignment = Alignment.Center
        ) {
            // Everything but the list is 250 dp (title, filter, count, value
            // field, action row). The list takes what the keyboard leaves, so
            // the card shrinks rather than sliding its footer behind the IME.
            val listHeight = (maxHeight - 250.dp).coerceIn(88.dp, 196.dp)
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = colors.surface,
                border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 18.dp)
                        .padding(top = 14.dp, bottom = 12.dp)
                ) {
                    Text(
                        text = "String Table",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.textPrimary
                    )
                    Spacer(Modifier.height(10.dp))

                    HermesCompactFilter(
                        query = query,
                        onQueryChange = {
                            query = it
                            error = null
                        }
                    )
                    Spacer(Modifier.height(8.dp))

                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(listHeight)
                            .clip(RoundedCornerShape(8.dp))
                            .background(colors.card)
                            .border(1.dp, colors.border, RoundedCornerShape(8.dp))
                    ) {
                        if (rows.isEmpty()) {
                            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                                Text(
                                    text = when {
                                        busy -> "Reading the string table…"
                                        query.isNotBlank() -> "No strings match \"$query\""
                                        else -> "This bundle has no strings"
                                    },
                                    color = colors.textSecondary,
                                    fontSize = 12.sp
                                )
                            }
                        } else {
                            LazyColumn(
                                modifier = Modifier.fillMaxSize().padding(vertical = 2.dp),
                                flingBehavior = rememberMomentumFlingBehavior()
                            ) {
                                items(items = rows, key = { it.id }, contentType = { "hbc-string" }) { s ->
                                    HermesStringRow(
                                        string = s,
                                        selected = picked?.id == s.id,
                                        onClick = {
                                            picked = s
                                            text = s.value
                                            error = null
                                        }
                                    )
                                }
                            }
                        }
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = if (total > rows.size) "${rows.size} of ${plural(total, "string")}" else plural(total, "string"),
                        color = colors.textSecondary,
                        fontSize = 10.5.sp,
                        modifier = Modifier.padding(horizontal = 2.dp)
                    )

                    if (picked != null) {
                        Spacer(Modifier.height(8.dp))
                        HermesCompactValueField(
                            label = "New value · #${picked!!.id}",
                            value = text,
                            isError = error != null,
                            onValueChange = {
                                text = it
                                error = null
                            }
                        )
                    }
                    if (error != null) {
                        Spacer(Modifier.height(6.dp))
                        Text(text = error!!, color = colors.fault, fontSize = 12.sp)
                    }

                    // XREFs anchors the left so the two dismiss/patch actions
                    // stay together on the right, where the thumb expects them.
                    DialogFooter(horizontalArrangement = Arrangement.SpaceBetween) {
                        DialogSecondaryButton(
                            label = "XREFs",
                            enabled = !busy && picked != null,
                            accent = true,
                            onClick = { picked?.let { viewModel.loadHermesStringXrefs(it) } }
                        )
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            DialogSecondaryButton(label = "Close", onClick = onDismiss, enabled = !busy)
                            Spacer(Modifier.width(8.dp))
                            DialogPrimaryButton(
                                label = "Patch String",
                                loading = busy,
                                enabled = !busy && picked != null && text != picked?.value && text.isNotBlank(),
                                onClick = {
                                    val target = picked ?: return@DialogPrimaryButton
                                    viewModel.patchHermesString(target.id, text) { reason ->
                                        if (reason == null) {
                                            picked = target.copy(value = text)
                                            toast("Patched string #${target.id}")
                                            viewModel.loadHermesStrings(query)
                                        } else {
                                            error = reason
                                        }
                                    }
                                }
                            )
                        }
                    }
                }
            }
        }
    }

    val xrefTarget by viewModel.hermesXrefString.collectAsState()
    if (xrefTarget != null) {
        HermesStringXrefDialog(
            viewModel = viewModel,
            onDismiss = { viewModel.clearHermesStringXrefs() },
            onJump = { ref ->
                // The xref clears its own state on the way out, so this only
                // has to close the sheet it was opened from.
                viewModel.openHermesXref(ref)
                onDismiss()
            }
        )
    }
}

/**
 * Which functions load one string, and the instruction that loads it. Tapping a
 * row jumps to that function in Code > Disasm. The native side scans every
 * function the first time and caches the index per bundle, so only the first
 * string opened on a bundle waits on the spinner.
 */
@Composable
internal fun HermesStringXrefDialog(
    viewModel: ELFTraceViewModel,
    onDismiss: () -> Unit,
    onJump: (HermesStringXref) -> Unit
) {
    val colors = LocalELFTraceColors.current
    val string by viewModel.hermesXrefString.collectAsState()
    val xrefs by viewModel.hermesXrefs.collectAsState()
    val busy by viewModel.hermesXrefsBusy.collectAsState()
    val target = string ?: return

    val title = when {
        busy -> "Cross-References"
        xrefs.isEmpty() -> "No Cross-References"
        xrefs.size == 1 -> "1 Cross-Reference"
        else -> "${xrefs.size} Cross-References"
    }

    AlertDialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = colors.surface,
            border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp)
                .heightIn(max = dialogMaxHeight())
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)
            ) {
                Text(title, color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(4.dp))
                Text(
                    "\"${target.value}\"",
                    color = colors.textPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    "string #${target.id}",
                    color = colors.textSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp
                )
                Spacer(Modifier.height(8.dp))

                when {
                    busy -> Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(14.dp),
                            strokeWidth = 2.dp,
                            color = colors.primary
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            "Scanning function bytecode",
                            color = colors.textSecondary,
                            fontSize = 12.sp
                        )
                    }

                    xrefs.isEmpty() -> Text(
                        "No instruction in this bundle loads this string.",
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )

                    else -> LazyColumn(
                        modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
                        flingBehavior = rememberMomentumFlingBehavior(),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        items(
                            items = xrefs,
                            key = { "${it.functionId}:${it.offset}" },
                            contentType = { "hbc-xref" }
                        ) { ref ->
                            HermesXrefRow(ref = ref, onClick = { onJump(ref) })
                        }
                    }
                }

                DialogFooter {
                    DialogCloseButton(onClick = onDismiss)
                }
            }
        }
    }
}

/**
 * One function that loads a string, as a flat row: name and offset on the first
 * line, the opcode that loads it on the second. No card border, no "·" between
 * opcode and offset — the right-aligned hex is the separator.
 */
@Composable
internal fun HermesXrefRow(ref: HermesStringXref, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    FlatRow(onClick = onClick, onClickLabel = "Open ${ref.name}") {
        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    ref.name,
                    color = colors.primary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    "0x${"%08X".format(ref.offset)}",
                    color = colors.address,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp
                )
            }
            Text(
                ref.opcode,
                color = colors.textPrimary,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

/**
 * Who creates this function as a closure, and which closures it creates, from
 * one static scan of every function's `CreateClosure`-family instructions.
 * Tapping a row jumps to that function in Code > Disasm.
 */
@Composable
internal fun HermesFunctionCallsDialog(
    calls: HermesFunctionCalls,
    scanning: Boolean = false,
    onDismiss: () -> Unit,
    onJump: (HermesFunctionRef) -> Unit
) {
    val colors = LocalELFTraceColors.current
    val target = calls
    val empty = target.callers.isEmpty() && target.closures.isEmpty()

    AlertDialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = colors.surface,
            border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp)
                .heightIn(max = dialogMaxHeight())
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)
            ) {
                Text("Calls", color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(4.dp))
                Text(
                    target.name.ifBlank { "fn_${target.id}" },
                    color = colors.textPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    "fn #${target.id} · ${callsSummary(target)}",
                    color = colors.textSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp
                )
                Spacer(Modifier.height(8.dp))

                when {
                    scanning -> Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(14.dp),
                            strokeWidth = 2.dp,
                            color = colors.primary
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            "Scanning closure bytecode",
                            color = colors.textSecondary,
                            fontSize = 12.sp
                        )
                    }

                    target.error != null -> Text(
                        target.error,
                        color = colors.fault,
                        fontSize = 12.sp
                    )

                    else -> if (empty) Text(
                        "No function creates a closure here, and this body creates none.",
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )
                }

                if (!scanning && target.error == null && !empty) {
                    var selectedTab by remember(target.id) {
                        mutableStateOf(if (target.callers.isNotEmpty()) 0 else 1)
                    }
                    SegmentedTabs(
                        labels = listOf(
                            "Callers (${target.callers.size})",
                            "Closures (${target.closures.size})"
                        ),
                        selected = selectedTab,
                        onSelect = { selectedTab = it }
                    )
                    Spacer(Modifier.height(6.dp))

                    val refs = if (selectedTab == 0) target.callers else target.closures
                    if (refs.isEmpty()) {
                        Box(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 24.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                if (selectedTab == 0) {
                                    "No function creates a closure here."
                                } else {
                                    "This body creates no closures."
                                },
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
                            items(
                                items = refs,
                                key = { "${it.functionId}:${it.offset}" },
                                contentType = { "hbc-calls-row" }
                            ) { ref ->
                                HermesCallRow(ref = ref, onClick = { onJump(ref) })
                            }
                        }
                    }
                }

                DialogFooter {
                    DialogCloseButton(onClick = onDismiss)
                }
            }
        }
    }
}

/** A caller, or a closure this function runs: name, instruction, opcode. */
@Composable
internal fun HermesCallRow(ref: HermesFunctionRef, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    FlatRow(onClick = onClick, onClickLabel = "Open ${ref.name}") {
        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    ref.name,
                    color = colors.primary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    "0x${"%08X".format(ref.offset)}",
                    color = colors.address,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp
                )
            }
            Text(
                "${ref.opcode}  fn #${ref.functionId}",
                color = colors.textSecondary,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

/** "2 callers · 1 closure", for the sheet's subtitle line. */
internal fun callsSummary(calls: HermesFunctionCalls): String =
    plural(calls.callers.size, "caller") + " · " +
        plural(calls.closures.size, "closure")

/**
 * One-line search field with the Files search bar's shape: 40 dp tall, no
 * floating label, so the string list keeps more rows visible above the
 * keyboard. The native side filters, so this only carries the query.
 */
@Composable
internal fun HermesCompactFilter(query: String, onQueryChange: (String) -> Unit) {
    val colors = LocalELFTraceColors.current
    var focused by remember { mutableStateOf(false) }

    BasicTextField(
        value = query,
        onValueChange = onQueryChange,
        singleLine = true,
        textStyle = TextStyle(
            fontFamily = FontFamily.Monospace,
            fontSize = 12.5.sp,
            color = colors.textPrimary
        ),
        cursorBrush = SolidColor(colors.primary),
        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
        modifier = Modifier
            .fillMaxWidth()
            .height(40.dp)
            .onFocusChanged { focused = it.isFocused }
            .semantics { contentDescription = "Filter strings" },
        decorationBox = { inner ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .clip(RoundedCornerShape(10.dp))
                    .background(colors.card)
                    .border(
                        1.dp,
                        if (focused) colors.primary else colors.border,
                        RoundedCornerShape(10.dp)
                    )
                    .padding(start = 10.dp, end = 2.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    Icons.Default.Search,
                    contentDescription = null,
                    tint = if (focused) colors.primary else colors.textSecondary,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(Modifier.width(8.dp))
                Box(
                    modifier = Modifier.weight(1f),
                    contentAlignment = Alignment.CenterStart
                ) {
                    if (query.isEmpty()) {
                        Text(
                            text = "Filter strings",
                            color = colors.textSecondary,
                            fontSize = 12.5.sp,
                            maxLines = 1
                        )
                    }
                    inner()
                }
                if (query.isNotEmpty()) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { onQueryChange("") },
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            Icons.Default.Close,
                            contentDescription = "Clear filter",
                            tint = colors.textSecondary,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }
        }
    )
}

/**
 * The patch value editor, shaped like the filter above it: one 44 dp line with
 * the string's label inline, so the string list keeps its rows above the
 * keyboard instead of losing them to a tall outlined field.
 */
@Composable
internal fun HermesCompactValueField(
    label: String,
    value: String,
    isError: Boolean,
    onValueChange: (String) -> Unit
) {
    val colors = LocalELFTraceColors.current
    var focused by remember { mutableStateOf(false) }
    val borderColor = when {
        isError -> colors.fault
        focused -> colors.primary
        else -> colors.border
    }

    BasicTextField(
        value = value,
        onValueChange = onValueChange,
        singleLine = true,
        textStyle = TextStyle(
            fontFamily = FontFamily.Monospace,
            fontSize = 12.5.sp,
            color = colors.textPrimary
        ),
        cursorBrush = SolidColor(colors.primary),
        modifier = Modifier
            .fillMaxWidth()
            .height(44.dp)
            .onFocusChanged { focused = it.isFocused }
            .semantics { contentDescription = label },
        decorationBox = { inner ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .clip(RoundedCornerShape(10.dp))
                    .background(colors.card)
                    .border(1.dp, borderColor, RoundedCornerShape(10.dp))
                    .padding(start = 10.dp, end = 10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = label,
                    color = colors.textSecondary,
                    fontSize = 10.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.widthIn(max = 118.dp)
                )
                Spacer(Modifier.width(8.dp))
                Box(
                    modifier = Modifier.weight(1f),
                    contentAlignment = Alignment.CenterStart
                ) {
                    inner()
                }
            }
        }
    )
}

/** One string-table entry: id, then the value, monospace and single line. */
@Composable
private fun HermesStringRow(string: HermesString, selected: Boolean, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(5.dp))
            .background(if (selected) colors.primary.copy(alpha = 0.14f) else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = "#${string.id}",
            color = colors.address,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp,
            modifier = Modifier.width(56.dp)
        )
        Text(
            text = string.value,
            color = if (selected) colors.textPrimary else colors.operands,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.5.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
    }
}

/** Hex view of the selected function body, read a window at a time. */
@Composable
fun HermesHexScreen(viewModel: ELFTraceViewModel) {
    val colors = LocalELFTraceColors.current
    val selected by viewModel.hermesSelected.collectAsState()
    val hex by viewModel.hermesHex.collectAsState()
    val summary by viewModel.hermesSummary.collectAsState()
    val fn = selected

    // A patch can leave size and offset unchanged (an equal-length instruction
    // edit), so the accepted-patch count is part of the key as well.
    LaunchedEffect(fn?.id, fn?.offset, fn?.size, summary?.patches) {
        if (fn != null) viewModel.loadHermesHex(fn.offset, minOf(fn.size, 4096L))
    }

    val page = hex
    val rows = remember(page?.offset, page?.hex) { page?.let { hexRows(it) } ?: emptyList() }

    Column(modifier = Modifier.fillMaxSize()) {
        if (fn == null) {
            Column(modifier = Modifier.padding(12.dp)) {
                Eyebrow("NO FUNCTION")
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Pick a function in Files to inspect its bytes.",
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
            }
            return@Column
        }
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "0x${"%08X".format(fn.offset)}",
                fontFamily = FontFamily.Monospace,
                fontSize = 11.sp,
                color = colors.address
            )
            Spacer(Modifier.width(16.dp))
            Text(
                text = "${page?.length ?: 0} of ${plural(page?.total ?: 0, "byte")}",
                fontFamily = FontFamily.Monospace,
                fontSize = 11.sp,
                color = colors.textSecondary
            )
        }
        // The same edge-to-edge table, column rules and 8-byte rows as the ELF hex tab.
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
        ) {
            ClampedCodeFontScale(max = HEX_TABLE_FONT_SCALE_CAP) {
                val metrics = rememberHexTableMetrics(HEX_TABLE_FONT_SIZE)
                HexTable(
                    metrics = metrics,
                    flingBehavior = rememberMomentumFlingBehavior(),
                    modifier = Modifier.fillMaxSize()
                ) {
                    itemsIndexed(rows) { index, row ->
                        HermesHexRowView(row, metrics = metrics, zebra = index % 2 == 1)
                    }
                }
            }
        }
    }
}

/** One hex row: the offset, its bytes and their ASCII gutter, as three cells. */
internal data class HermesHexRow(val address: Long, val hex: String, val ascii: String)

/** Render a hex window as 8-byte rows with an ASCII gutter. */
internal fun hexRows(page: HermesHexPage): List<HermesHexRow> {
    val bytes = page.hex.chunked(2).mapNotNull { it.toIntOrNull(16)?.toByte() }
    return bytes.chunked(HEX_BYTES_PER_ROW).mapIndexed { index, chunk ->
        val address = page.offset + index.toLong() * HEX_BYTES_PER_ROW
        // Uppercase, one space between bytes, so the ruler's 0..7 labels one byte each.
        val hex = chunk.joinToString(" ") { "%02X".format(it) }
        val ascii = chunk.joinToString("") { b ->
            val c = b.toInt() and 0xff
            // MT Manager renders control and high bytes as blanks, not dots.
            if (c in 0x20..0x7e) c.toChar().toString() else " "
        }
        HermesHexRow(address = address, hex = hex, ascii = ascii)
    }
}

/** The same rows as one copyable line each, columns padded to a fixed width. */
internal fun hexLines(page: HermesHexPage): List<String> =
    hexRows(page).map { row ->
        "%08X  %-${HEX_COLUMN_WIDTH}s  %s".format(
            row.address,
            row.hex,
            row.ascii.padEnd(HEX_BYTES_PER_ROW)
        )
    }

/**
 * One hex row in the same three columns as the ELF hex tab: the offset in the
 * address colour, the bytes in the hex colour and the ASCII gutter in the operand
 * colour. [HexRowLayout] sizes the offset and the gutter to eight monospace
 * characters and gives the bytes the rest, rules separate the columns, and
 * [zebra] tints every other row so a long line is easy to follow. The gutter is
 * padded to eight characters so a short last row keeps the byte column in place.
 */
@Composable
internal fun HermesHexRowView(
    row: HermesHexRow,
    metrics: HexTableMetrics = rememberHexTableMetrics(HEX_TABLE_FONT_SIZE),
    zebra: Boolean = false
) {
    val colors = LocalELFTraceColors.current
    HexRowLayout(
        metrics = metrics,
        background = if (zebra && !colors.isDark) {
            colors.textPrimary.copy(alpha = HEX_ZEBRA_ALPHA)
        } else {
            Color.Transparent
        },
        midRule = true,
        addressContent = {
            Text(
                text = "%08X".format(row.address),
                color = colors.address,
                fontFamily = FontFamily.Monospace,
                fontSize = HEX_TABLE_FONT_SIZE,
                fontWeight = FontWeight.Normal,
                maxLines = 1,
                softWrap = false
            )
        },
        hexContent = {
            HexByteCells(row.hex, colors.hexBytes, HEX_TABLE_FONT_SIZE)
        },
        asciiContent = {
            Text(
                text = row.ascii.padEnd(HEX_BYTES_PER_ROW),
                color = colors.operands,
                fontFamily = FontFamily.Monospace,
                fontSize = HEX_TABLE_FONT_SIZE,
                maxLines = 1,
                softWrap = false
            )
        }
    )
}

/**
 * Bytes on a hex row. Eight, not sixteen: an offset, sixteen hex bytes and a
 * sixteen-character gutter do not fit a phone column at a 1.15x font scale, and
 * the last bytes and the ASCII column were the part that got clipped.
 */
internal const val HEX_BYTES_PER_ROW = 8

/** Width of `XX XX XX XX XX XX XX XX`, the single spaces included. */
internal const val HEX_COLUMN_WIDTH = HEX_BYTES_PER_ROW * 3 - 1

/**
 * The Code tab's document actions. A plain [Row] of three equally weighted
 * chips: a FlowRow put "Export" on a second line as soon as the system font
 * grew, and the row read as two unrelated groups.
 */
@Composable
internal fun HermesCodeActionRow(
    canEdit: Boolean,
    busy: Boolean,
    onEdit: () -> Unit,
    onPatchString: () -> Unit,
    onExport: () -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        HermesAction(
            label = "Edit HASM",
            icon = Icons.Default.Edit,
            enabled = canEdit,
            accent = true,
            modifier = Modifier.weight(1f),
            onClick = onEdit
        )
        HermesAction(
            label = "Patch String",
            icon = Icons.Default.TextFields,
            enabled = !busy,
            modifier = Modifier.weight(1f),
            onClick = onPatchString
        )
        HermesAction(
            label = "Export",
            icon = Icons.Default.FileDownload,
            enabled = !busy,
            modifier = Modifier.weight(1f),
            onClick = onExport
        )
    }
}

/** Small bordered action chip that matches the app's semi-box shape. */
@Composable
private fun HermesAction(
    label: String,
    icon: ImageVector,
    enabled: Boolean,
    accent: Boolean = false,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    val content = if (accent) colors.primary else colors.textSecondary
    // An enlarged system font spends the chip's width on the label instead of
    // the icon, so "Patch String" stays whole on a shared row of three.
    val showIcon = LocalDensity.current.fontScale <= CODE_FONT_SCALE_CAP
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(9.dp))
            .border(1.dp, if (accent) colors.primary.copy(alpha = 0.45f) else colors.border, RoundedCornerShape(9.dp))
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = if (showIcon) 8.dp else 4.dp, vertical = 7.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (showIcon) {
            Icon(
                icon,
                contentDescription = null,
                tint = if (enabled) content else colors.textSecondary.copy(alpha = 0.4f),
                modifier = Modifier.size(14.dp)
            )
            Spacer(Modifier.width(4.dp))
        }
        Text(
            text = label,
            color = if (enabled) content else colors.textSecondary.copy(alpha = 0.4f),
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}
