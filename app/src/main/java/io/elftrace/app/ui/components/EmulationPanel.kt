package io.elftrace.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.EmuArch
import io.elftrace.app.core.models.EmuMemoryChange
import io.elftrace.app.core.models.EmuTraceStep
import io.elftrace.app.core.models.EmulationReport
import io.elftrace.app.core.models.PathDecisionPoint
import io.elftrace.app.core.models.PathToOffsetReport
import io.elftrace.app.ui.screens.plural
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.ELFTraceColors
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.heading
import io.elftrace.app.ui.theme.rowHeight
import io.elftrace.app.ui.theme.scaledHeight
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.EmulationForm
import io.elftrace.app.viewmodel.JavaApp
import io.elftrace.app.viewmodel.SavedRun

/** Trace rows shown before `Show all`; the full trace is capped at 200 anyway. */
private const val TRACE_PREVIEW_ROWS = 8

/** Memory changes shown before "Show All". */
private const val MEMORY_PREVIEW_ROWS = 3

/** Notes shown before `Show all`; past four the list reads as a wall of gray. */
private const val NOTES_PREVIEW_ROWS = 4

/**
 * Emulation form plus result card, shared by the disassembly sheet's
 * `Run Function` dialog and the Analysis tab's Emulate pane, so both doors
 * run one implementation. State resets whenever [address] changes.
 */
@Composable
fun EmulationPanel(
    address: Long,
    modifier: Modifier = Modifier,
    name: String? = null,
    arch: EmuArch = EmuArch.UNKNOWN,
    /** Class constructor that builds the receiver for [address], when the
     *  symbol table has one. Its presence is what adds `Run with object`. */
    constructorName: String? = null,
    emulate: (Long, String, (EmulationReport) -> Unit) -> Unit,
    onRunningChange: (Boolean) -> Unit = {},
    /** Called when the user asks to cancel a running emulation. */
    onCancel: (() -> Unit)? = null,
    onClose: (() -> Unit)? = null,
    /** Jump to a trace row's address in Code > Disasm. Absent = rows not tappable. */
    onOpenTrace: ((Long, String?) -> Unit)? = null,
    /** Static decision-point path to an offset. Absent = no Target field. */
    pathToOffset: ((Long, (PathToOffsetReport) -> Unit) -> Unit)? = null,
    /** The app the library belongs to, when it is known. */
    app: JavaApp? = null,
    /** Draw the `symbol · address` line under the result title. Off when the
     *  screen above already shows both in its back-bar. */
    showContext: Boolean = true,
    /** Keep the title and the `Close / Run again` row fixed and scroll only the
     *  middle body. Needs a height-bounded parent (the Disasm dialog); off in
     *  the Emulate pane, which already scrolls as a page. */
    pinnedChrome: Boolean = false,
    /** Earlier runs of this function, the newest first. */
    runs: List<SavedRun> = emptyList(),
    /** A run finished: keep it with its inputs. */
    onRunDone: ((EmulationForm, Boolean, EmulationReport) -> Unit)? = null,
    onForgetRun: ((SavedRun) -> Unit)? = null
) {
    val colors = LocalELFTraceColors.current
    var argsInput by remember(address) { mutableStateOf("") }
    var stringInput by remember(address) { mutableStateOf("") }
    var targetInput by remember(address) { mutableStateOf("") }
    // The other inputs; the app stays the same from one function to the next.
    var more by remember(address, app) { mutableStateOf(EmulationForm(app = app ?: JavaApp())) }
    var moreOpen by remember { mutableStateOf(false) }
    var pathLoading by remember(address) { mutableStateOf(false) }
    var pathReport by remember(address) { mutableStateOf<PathToOffsetReport?>(null) }
    var running by remember(address) { mutableStateOf(false) }
    var report by remember(address) { mutableStateOf<EmulationReport?>(null) }
    var traceExpanded by remember(address) { mutableStateOf(false) }
    var runningSeconds by remember(address) { mutableIntStateOf(0) }
    var picked by remember(address) { mutableStateOf<List<Long>>(emptyList()) }
    var comparing by remember(address) { mutableStateOf<Pair<SavedRun, SavedRun>?>(null) }

    LaunchedEffect(running) { onRunningChange(running) }
    LaunchedEffect(running) {
        if (running) {
            runningSeconds = 0
            while (true) {
                kotlinx.coroutines.delay(1000)
                runningSeconds += 1
            }
        }
    }

    Column(modifier = modifier.fillMaxWidth()) {
        val current = report
        val shown = comparing
        if (shown != null) {
            Column(
                Modifier.fillMaxWidth().then(
                    if (pinnedChrome) Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()) else Modifier
                )
            ) {
                RunComparison(shown.first, shown.second, onBack = { comparing = null })
            }
        } else if (current == null) {
            Text(tr("Emulate Function"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
            Spacer(Modifier.height(4.dp))
            Text(
                text = "Runs ${name ?: "the function"} at 0x${"%08X".format(address)} on a sandboxed emulator. Nothing is written to the file.",
                color = colors.textSecondary,
                fontSize = SmallText
            )
            if (constructorName != null) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Constructor $constructorName available",
                    color = colors.textSecondary,
                    fontSize = SmallText,
                    maxLines = 1
                )
            }
            Spacer(Modifier.height(10.dp))
            val form = more.copy(args = argsInput, stackString = stringInput, stopAt = parseOffset(targetInput))
            val problem = form.problem()
            val run: (EmulationForm, Boolean) -> Unit = { inputs, withObject ->
                running = true
                emulate(address, inputs.toJson(withObject)) { rep ->
                    running = false
                    report = rep
                    onRunDone?.invoke(inputs, withObject, rep)
                }
            }
            val start: (Boolean) -> Unit = { withObject -> run(form, withObject) }
            val load: (SavedRun) -> Unit = { saved ->
                argsInput = saved.form.args
                stringInput = saved.form.stackString
                targetInput = saved.form.stopAt?.let { "0x%x".format(it) }.orEmpty()
                more = saved.form
            }
            // The form scrolls between the fixed title and the fixed action row, so
            // a long PATH list never pushes Cancel | Run off the dialog.
            val formBody: @Composable ColumnScope.() -> Unit = {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    PanelLabel("INPUTS", colors)
                    Spacer(Modifier.weight(1f))
                    Text(
                        text = tr("Optional"),
                        color = colors.textSecondary,
                        fontSize = SmallText,
                        modifier = Modifier
                            .background(colors.border.copy(alpha = 0.4f), RoundedCornerShape(4.dp))
                            .padding(horizontal = 6.dp, vertical = 2.dp)
                    )
                }
                Spacer(Modifier.height(6.dp))
                OutlinedTextField(
                    value = argsInput,
                    onValueChange = { argsInput = it },
                    label = { Text(tr("Arguments")) },
                    placeholder = { Text("0x1, 100") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = colors.primary,
                        unfocusedBorderColor = colors.border,
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary
                    )
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = arch.argumentHint,
                    color = colors.textSecondary,
                    fontSize = SmallText
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = stringInput,
                    onValueChange = { stringInput = it },
                    label = { Text(tr("Stack string")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = colors.primary,
                        unfocusedBorderColor = colors.border,
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary
                    )
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Placed on the stack before the call",
                    color = colors.textSecondary,
                    fontSize = SmallText
                )
                MoreInputs(form, moreOpen, { moreOpen = it }) { more = it }
                if (problem != null) Text(problem, color = colors.fault, fontSize = 11.sp)
                if (runs.isNotEmpty()) {
                    EarlierRuns(
                        runs,
                        picked,
                        RunActions(
                            load = load,
                            again = { saved ->
                                load(saved)
                                run(saved.form, saved.withObject)
                            },
                            pick = { saved ->
                                picked = if (saved.id in picked) picked - saved.id else (picked + saved.id).takeLast(2)
                            },
                            compare = {
                                val chosen = runs.filter { it.id in picked }.sortedBy { it.id }
                                if (chosen.size == 2) comparing = chosen[0] to chosen[1]
                            },
                            remove = onForgetRun?.let { forget ->
                                { saved: SavedRun ->
                                    picked = picked - saved.id
                                    forget(saved)
                                }
                            }
                        )
                    )
                }
                if (pathToOffset != null) {
                    Spacer(Modifier.height(12.dp))
                    PanelLabel("TARGET", colors)
                    Spacer(Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = targetInput,
                            onValueChange = {
                                targetInput = it
                                pathReport = null
                            },
                            label = { Text(tr("Offset")) },
                            placeholder = { Text("0x6bc98") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = colors.primary,
                                unfocusedBorderColor = colors.border,
                                focusedTextColor = colors.textPrimary,
                                unfocusedTextColor = colors.textPrimary
                            )
                        )
                        Spacer(Modifier.width(8.dp))
                        OutlinedButton(
                            onClick = {
                                val target = parseOffset(targetInput) ?: return@OutlinedButton
                                pathLoading = true
                                pathToOffset(target) { found ->
                                    pathLoading = false
                                    pathReport = found
                                }
                            },
                            enabled = !pathLoading && parseOffset(targetInput) != null,
                            modifier = Modifier.height(scaledHeight(rowHeight(tall = 44.dp, compact = 36.dp))),
                            shape = RoundedCornerShape(8.dp),
                            colors = ButtonDefaults.outlinedButtonColors(containerColor = colors.card),
                            border = BorderStroke(1.dp, colors.border)
                        ) {
                            Text(
                                text = if (pathLoading) "…" else tr("Path"),
                                color = colors.primary,
                                fontSize = 12.sp
                            )
                        }
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Paste a crash or backtrace offset: Path lists the branch decisions, Run stops there.",
                        color = colors.textSecondary,
                        fontSize = SmallText
                    )
                    val found = pathReport
                    if (found != null) {
                        Spacer(Modifier.height(8.dp))
                        if (found.error != null) {
                            Text(found.error, color = colors.fault, fontSize = SmallText)
                        } else {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = tr("PATH  ") +
                                        (found.function_name.ifBlank { "function" }) +
                                        " + 0x" + found.function_offset.toString(16),
                                    color = colors.textSecondary,
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = SmallText,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false)
                                )
                                Spacer(Modifier.width(6.dp))
                                Icon(
                                    Icons.AutoMirrored.Rounded.ArrowForward,
                                    contentDescription = null,
                                    tint = colors.textSecondary,
                                    modifier = Modifier.size(12.dp)
                                )
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    text = "0x" + "%08X".format(found.target_address),
                                    color = colors.textSecondary,
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = SmallText,
                                    maxLines = 1
                                )
                            }
                            if (found.decision_points.isEmpty()) {
                                Text(
                                    text = "No branch decisions before this offset.",
                                    color = colors.textSecondary,
                                    fontSize = SmallText,
                                    modifier = Modifier.padding(top = 4.dp)
                                )
                            } else {
                                found.decision_points.forEach { point ->
                                    EmuPathRow(point, colors, onOpenTrace)
                                }
                            }
                        }
                    }
                }
            }
            if (pinnedChrome) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = false)
                        .verticalScroll(rememberScrollState()),
                    content = formBody
                )
                Spacer(Modifier.height(12.dp))
            } else {
                formBody()
                Spacer(Modifier.height(18.dp))
            }
            // The variant goes above the shared row, then Cancel | Run side by
            // side: the primary keeps the right edge where the thumb lands, and
            // nothing is stacked below it, so the panel ends on its action.
            if (constructorName != null) {
                OutlinedButton(
                    onClick = { start(true) },
                    enabled = !running,
                    modifier = Modifier.fillMaxWidth().height(scaledHeight(rowHeight(tall = 44.dp, compact = 36.dp))),
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.outlinedButtonColors(containerColor = colors.card),
                    border = BorderStroke(1.dp, colors.border)
                ) {
                    Text(tr("Run with object"), color = colors.primary, fontSize = 12.sp)
                }
                Spacer(Modifier.height(8.dp))
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (running) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = colors.primary
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = "Running · ${runningSeconds}s",
                        color = colors.textSecondary,
                        fontSize = 11.sp,
                        fontFamily = LocalCodeFontFamily.current
                    )
                    Spacer(Modifier.width(8.dp))
                }
                if (onCancel != null && running) {
                    OutlinedButton(
                        onClick = onCancel,
                        enabled = true,
                        modifier = Modifier.height(scaledHeight(rowHeight(tall = 36.dp, compact = 32.dp))),
                        shape = RoundedCornerShape(9.dp),
                        colors = ButtonDefaults.outlinedButtonColors(containerColor = Color.Transparent),
                        border = BorderStroke(1.dp, colors.border)
                    ) {
                        Text(tr("Cancel"), color = colors.primary, fontSize = 13.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                } else if (onClose != null) {
                    OutlinedButton(
                        onClick = onClose,
                        enabled = !running,
                        modifier = Modifier.height(scaledHeight(rowHeight(tall = 36.dp, compact = 32.dp))),
                        shape = RoundedCornerShape(9.dp),
                        colors = ButtonDefaults.outlinedButtonColors(containerColor = Color.Transparent),
                        border = BorderStroke(1.dp, colors.border)
                    ) {
                        Text(
                            text = tr(if (onCancel != null) "Close" else "Cancel"),
                            color = colors.textSecondary,
                            fontSize = 13.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                }
                EmuActionButton(
                    label = if (running) "Running" else "Run",
                    colors = colors,
                    running = running,
                    enabled = !running && problem == null,
                    onClick = { start(false) }
                )
            }
        } else {
            EmuResultHeader(current, name, showContext, colors)
            val body: @Composable ColumnScope.() -> Unit = {
                EmuResultBody(
                    current = current,
                    arch = arch,
                    colors = colors,
                    traceExpanded = traceExpanded,
                    onToggleTrace = { traceExpanded = !traceExpanded },
                    onOpenTrace = onOpenTrace
                )
            }
            if (pinnedChrome) {
                // The dialog bounds the panel's height, so the middle takes what
                // is left and scrolls; the title and the Close / Run again row
                // stay on screen even with a 200-entry TRACE expanded.
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = false)
                        .verticalScroll(rememberScrollState()),
                    content = body
                )
                Spacer(Modifier.height(12.dp))
            } else {
                body()
                Spacer(Modifier.height(14.dp))
            }
            // The run just kept is the newest; the one before it is what changed.
            val previous = runs.takeIf { it.firstOrNull()?.report == current }?.getOrNull(1)
            EmuResultFooter(
                colors,
                running,
                onClose,
                onCompare = previous?.let { older -> { comparing = older to runs.first() } }
            ) { report = null }
        }
    }
}

/** Title plus the `symbol · address` line the dialog keeps above the scroll. */
@Composable
private fun EmuResultHeader(
    current: EmulationReport,
    name: String?,
    showContext: Boolean,
    colors: ELFTraceColors
) {
    Text(tr("Emulation Result"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
    if (showContext) {
        Spacer(Modifier.height(2.dp))
        Text(
            text = (name ?: "function") + "  ·  0x" + "%08X".format(current.function),
            color = colors.textSecondary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = SmallText,
            maxLines = 1
        )
    }
    Spacer(Modifier.height(10.dp))
}

/** Everything between the title and the actions: the scrolling half of the dialog. */
@Composable
private fun EmuResultBody(
    current: EmulationReport,
    arch: EmuArch,
    colors: ELFTraceColors,
    traceExpanded: Boolean,
    onToggleTrace: () -> Unit,
    onOpenTrace: ((Long, String?) -> Unit)?
) {
    if (current.error != null) {
        Text(
            text = current.error,
            color = colors.fault,
            fontSize = 11.sp
        )
    } else {
        EmuStopLine(current.stop_reason, current.fault?.address, colors)
        Spacer(Modifier.height(4.dp))
        EmuResultRow("Return", "${arch.returnRegister} = 0x${"%08X".format(current.return_value)} (${current.return_value})", colors)
        current.constructed?.let {
            EmuResultRow("Object", "0x${"%08X".format(it)} (built by its constructor)", colors)
        }
        current.jni?.let { jni ->
            var first = true
            if (jni.served.isEmpty()) {
                EmuResultRow("JNI ${jni.table}", "nothing served", colors)
                first = false
            } else {
                // One call per line: a wrapped run of ` · ` joins cannot be
                // scanned. The label prints once, and the rest of the group
                // leaves the same gutter empty.
                jni.served.forEach { call ->
                    EmuResultRow(
                        "JNI ${jni.table}",
                        "${call.name} ×${call.calls}",
                        colors,
                        showLabel = first
                    )
                    first = false
                }
            }
            val vmNote = if (jni.live_vm) "live JVM" else "stub table"
            EmuResultRow("JNI ${jni.table}", vmNote, colors, showLabel = first)
            jni.refused?.let { EmuResultRow("JNI stop", it, colors) }
        }
        current.output?.let { EmuResultRow("Buffer", bufferText(it), colors) }
        current.return_string?.let {
            EmuResultRow("Return string", "\"$it\"", colors)
        }
        if (current.strings.isNotEmpty()) {
            EmuResultRow("Strings", current.strings.joinToString(" · ") { "\"$it\"" }, colors)
        }
        if (current.imports_called.isNotEmpty()) {
            current.imports_called.forEachIndexed { index, call ->
                EmuResultRow(
                    "Imports",
                    "${call.name} ×${call.calls}",
                    colors,
                    showLabel = index == 0
                )
            }
        }
        if (current.stub_log.isNotEmpty()) {
            current.stub_log.forEachIndexed { index, call ->
                val args = call.args.joinToString(", ") { arg ->
                    if (arg > 0xFFF) "0x${"%X".format(arg)}" else arg.toString()
                }
                val value = call.return_value?.let { "0x${"%X".format(it)}" }
                val ret = when {
                    value == null -> "did not return"
                    call.return_string != null -> "\"${call.return_string}\" → $value"
                    else -> value
                }
                EmuResultRow(
                    "Stub calls",
                    "${call.name}($args) → $ret [${call.handled}]",
                    colors,
                    showLabel = index == 0
                )
            }
        }
        if (current.writes.isNotEmpty()) {
            current.writes.forEachIndexed { index, write ->
                EmuResultRow(
                    "Writes",
                    "0x${"%08X".format(write.address)} +${write.size}",
                    colors,
                    showLabel = index == 0
                )
            }
            EmuResultRow(
                "Writes",
                "total ${plural(current.write_bytes, "byte")}",
                colors,
                showLabel = false
            )
        }
        if (current.memory_changes.isNotEmpty()) {
            EmuMemorySection(current, colors, onOpenTrace)
        }
        if (current.trace.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            HorizontalDivider(color = colors.border)
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                PanelLabel("TRACE", colors)
                Spacer(Modifier.weight(1f))
                Text(
                    text = plural(current.trace.size, "target"),
                    color = colors.textSecondary,
                    fontSize = SmallText
                )
            }
            Spacer(Modifier.height(4.dp))
            val shown = if (traceExpanded) current.trace else current.trace.take(TRACE_PREVIEW_ROWS)
            shown.forEach { step ->
                EmuTraceRow(step, colors, onOpen = onOpenTrace)
            }
            if (current.trace.size > TRACE_PREVIEW_ROWS) {
                Text(
                    text = if (traceExpanded) tr("Show Less") else tr("Show All %s", current.trace.size),
                    color = colors.primary,
                    fontSize = 11.sp,
                    modifier = Modifier
                        .padding(top = 6.dp)
                        .clickable { onToggleTrace() }
                )
            }
            if (current.trace_dropped > 0) {
                Text(
                    text = "${current.trace_dropped} more not shown (200-entry cap)",
                    color = colors.textSecondary,
                    fontSize = SmallText,
                    modifier = Modifier.padding(top = 6.dp)
                )
            }
        }
        val called = current.trace
            .filter { it.kind == "call" }
            .mapNotNull { it.symbol }
            .toSet()
        val notes = novelNotes(current.warnings, listOfNotNull(current.jni?.refused), called)
        if (notes.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            HorizontalDivider(color = colors.border)
            Spacer(Modifier.height(8.dp))
            PanelLabel("NOTES", colors)
            var notesExpanded by remember(current.function) { mutableStateOf(false) }
            val shownNotes = if (notesExpanded) notes else notes.take(NOTES_PREVIEW_ROWS)
            shownNotes.forEach { note -> EmuNoteRow(note, colors) }
            if (notes.size > NOTES_PREVIEW_ROWS) {
                Text(
                    text = if (notesExpanded) tr("Show Less") else tr("Show All %s", notes.size),
                    color = colors.primary,
                    fontSize = 11.sp,
                    modifier = Modifier
                        .padding(top = 6.dp)
                        .clickable { notesExpanded = !notesExpanded }
                )
            }
        }
    }
}

/**
 * What the run left different in memory: decrypted strings, unpacked code,
 * filled tables. A change inside the library opens at its address.
 */
@Composable
private fun EmuMemorySection(
    report: EmulationReport,
    colors: ELFTraceColors,
    onOpen: ((Long, String?) -> Unit)?
) {
    val changes = report.memory_changes
    var expanded by remember(report) { mutableStateOf(false) }
    Spacer(Modifier.height(10.dp))
    HorizontalDivider(color = colors.border)
    Spacer(Modifier.height(8.dp))
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        PanelLabel("MEMORY CHANGES", colors)
        Spacer(Modifier.weight(1f))
        Text(
            text = plural(changes.size + report.memory_dropped, "range"),
            color = colors.textSecondary,
            fontSize = SmallText
        )
    }
    val shown = if (expanded) changes else changes.take(MEMORY_PREVIEW_ROWS)
    shown.forEach { change ->
        val open = onOpen.takeIf { change.inLibrary }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .then(if (open != null) Modifier.clickable { open(change.address, null) } else Modifier)
                .padding(vertical = 5.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = "0x" + "%08X".format(change.address),
                    color = if (open != null) colors.address else colors.textSecondary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = 11.sp
                )
                Text(
                    text = "${change.place} · ${plural(change.size, "byte")}",
                    color = colors.textSecondary,
                    fontSize = SmallText,
                    textAlign = TextAlign.End,
                    modifier = Modifier.weight(1f).padding(start = 8.dp)
                )
            }
            Text(
                text = EmuMemoryChange.preview(change.after),
                color = colors.textPrimary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 11.sp,
                lineHeight = 15.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = "was ${EmuMemoryChange.preview(change.before)}",
                color = colors.textSecondary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = SmallText,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
    if (changes.size > MEMORY_PREVIEW_ROWS) {
        Text(
            text = if (expanded) tr("Show Less") else tr("Show All %s", changes.size),
            color = colors.primary,
            fontSize = 11.sp,
            modifier = Modifier
                .padding(top = 6.dp)
                .clickable { expanded = !expanded }
        )
    }
    if (report.memory_dropped > 0) {
        Text(
            text = "${report.memory_dropped} more not shown (64-range cap)",
            color = colors.textSecondary,
            fontSize = SmallText,
            modifier = Modifier.padding(top = 6.dp)
        )
    }
}

/** One engine note: its leading symbol in the text color, the rest muted. */
@Composable
private fun EmuNoteRow(note: String, colors: ELFTraceColors) {
    // The notes are list items, not sentences: a full stop at the end of each
    // one reads as punctuation noise down the column.
    val trimmed = note.trim().removeSuffix(".")
    val (subject, rest) = noteSubject(trimmed)
    val body = if (subject.isEmpty()) {
        AnnotatedString(trimmed)
    } else {
        buildAnnotatedString {
            withStyle(SpanStyle(color = colors.textPrimary, fontWeight = FontWeight.Medium)) {
                append(subject)
            }
            if (rest.isNotEmpty()) {
                append(' ')
                append(rest)
            }
        }
    }
    Text(
        text = body,
        color = colors.textSecondary,
        fontSize = 11.sp,
        lineHeight = 15.sp,
        modifier = Modifier.padding(top = 5.dp)
    )
}

/** `Close | Run again`: pinned to the dialog's bottom edge, outside the scroll. */
@Composable
private fun EmuResultFooter(
    colors: ELFTraceColors,
    running: Boolean,
    onClose: (() -> Unit)?,
    onCompare: (() -> Unit)? = null,
    onRunAgain: () -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.End,
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (onCompare != null) {
            DialogTextButton("Compare with last", onClick = onCompare, enabled = !running)
            Spacer(Modifier.weight(1f))
        }
        if (onClose != null) {
            OutlinedButton(
                onClick = onClose,
                modifier = Modifier.height(scaledHeight(rowHeight(tall = 36.dp, compact = 32.dp))),
                shape = RoundedCornerShape(9.dp),
                colors = ButtonDefaults.outlinedButtonColors(containerColor = Color.Transparent),
                border = BorderStroke(1.dp, colors.border)
            ) {
                Text(tr("Close"), color = colors.textSecondary, fontSize = 12.5.sp)
            }
            Spacer(Modifier.width(8.dp))
        }
        EmuActionButton(
            label = if (running) "Running" else "Run Again",
            colors = colors,
            running = running,
            enabled = !running,
            showIcon = false,
            onClick = onRunAgain
        )
    }
}

/**
 * The panel's one action shape: a compact 9 dp semi-box that sizes to its label,
 * so `Run` and `Run Again` read as the same control and never become a banner.
 * Dialog footers pass [showIcon] = false; only the form's `Run` keeps the play
 * glyph, since a running state already swaps it for a spinner.
 */
@Composable
private fun EmuActionButton(
    label: String,
    colors: ELFTraceColors,
    modifier: Modifier = Modifier,
    running: Boolean = false,
    enabled: Boolean = true,
    showIcon: Boolean = true,
    onClick: () -> Unit
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(scaledHeight(rowHeight(tall = 36.dp, compact = 32.dp))),
        shape = RoundedCornerShape(9.dp),
        contentPadding = PaddingValues(horizontal = 18.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = colors.primary,
            contentColor = colors.bg,
            disabledContainerColor = colors.border,
            disabledContentColor = colors.textSecondary
        )
    ) {
        if (running) {
            CircularProgressIndicator(
                modifier = Modifier.size(15.dp),
                strokeWidth = 2.dp,
                color = colors.bg
            )
            Spacer(Modifier.width(6.dp))
        } else if (showIcon) {
            Icon(Icons.Default.PlayArrow, contentDescription = null, modifier = Modifier.size(17.dp))
            Spacer(Modifier.width(6.dp))
        }
        Text(label, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
    }
}

/** The stop reason as a short human sentence. */
@Composable
private fun EmuStopLine(reason: String, faultAddress: Long?, colors: ELFTraceColors) {
    Text(
        text = stopLine(reason, faultAddress),
        color = colors.textPrimary,
        fontSize = 12.sp,
        fontWeight = FontWeight.Medium
    )
}

@Composable
private fun PanelLabel(text: String, colors: ELFTraceColors) {
    Text(
        text = tr(text),
        color = colors.textSecondary,
        fontSize = SmallText,
        fontWeight = FontWeight.Bold,
        letterSpacing = 1.sp
    )
}

/**
 * One trace row: address, its symbol, the repeat count when a loop hit it again.
 * A `call` row is named after the import it called and sits on the block that
 * made the call, so tapping it lands on real code in both cases.
 */
@Composable
private fun EmuTraceRow(
    step: EmuTraceStep,
    colors: ELFTraceColors,
    onOpen: ((Long, String?) -> Unit)?
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (onOpen != null) Modifier.clickable { onOpen(step.address, step.symbol) } else Modifier)
            .padding(vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = "0x" + "%08X".format(step.address),
            color = colors.address,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.sp
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = step.symbol ?: (if (step.kind == "call") "call" else ""),
            color = if (step.kind == "call") colors.primary else colors.textPrimary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (step.kind == "call") {
            Text(
                text = "call",
                color = colors.textSecondary,
                fontSize = SmallText,
                modifier = Modifier.padding(start = 6.dp)
            )
        }
        if (step.count > 1) {
            Text(
                text = "×${step.count}",
                color = colors.textSecondary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = SmallText,
                modifier = Modifier.padding(start = 8.dp)
            )
        }
    }
}

@Composable
private fun EmuResultRow(
    label: String,
    value: String,
    colors: ELFTraceColors,
    showLabel: Boolean = true
) {
    Row(modifier = Modifier.fillMaxWidth().padding(top = 4.dp)) {
        Text(
            // A multi-line group (JNI VM, Imports, Writes) prints its label once
            // and leaves the gutter empty on the rest, so the block reads as one
            // list rather than a repeated column of shouting.
            if (showLabel) tr(label).uppercase() else "",
            color = colors.textSecondary.copy(alpha = 0.6f),
            fontSize = SmallText,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.sp,
            modifier = Modifier.width(92.dp)
        )
        Text(
            value,
            color = colors.textPrimary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.sp
        )
    }
}

/** Accept `0x6bc98`, decimal `441496`, or bare hex `6bc98`. */
private fun parseOffset(input: String): Long? {
    val text = input.trim()
    if (text.isEmpty()) return null
    return try {
        val value = when {
            text.startsWith("0x", ignoreCase = true) -> text.substring(2).toLong(16)
            text.all { it.isDigit() } -> text.toLong()
            else -> text.toLong(16)
        }
        value.takeIf { it >= 0 }
    } catch (_: NumberFormatException) {
        null
    }
}

/** One flat decision row: edge, branch address, then `cmp ...; b...`. */
@Composable
private fun EmuPathRow(
    point: PathDecisionPoint,
    colors: ELFTraceColors,
    onOpen: ((Long, String?) -> Unit)?
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (onOpen != null) Modifier.clickable { onOpen(point.address, point.instruction) } else Modifier)
            .padding(vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = point.edge,
            color = colors.primary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = SmallText,
            modifier = Modifier.width(52.dp)
        )
        Text(
            text = "0x" + "%08X".format(point.address),
            color = colors.address,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = SmallText,
            modifier = Modifier.width(88.dp)
        )
        Text(
            text = point.instruction,
            color = colors.textPrimary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = SmallText,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
    }
}
