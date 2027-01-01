package io.elftrace.app.ui.screens

import android.content.Context
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.google.gson.Gson
import io.elftrace.app.core.Clipboard
import io.elftrace.app.core.Messages
import io.elftrace.app.core.models.DeobfCandidate
import io.elftrace.app.core.models.DeobfDecoded
import io.elftrace.app.core.models.DeobfFinding
import io.elftrace.app.core.models.DeobfReport
import io.elftrace.app.core.models.DeobfStackString
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.viewmodel.DecryptorRun
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.Load
import io.elftrace.app.viewmodel.Screen

/**
 * Deobfuscation toolkit: the engine's scan of the library (decoded strings,
 * stack strings, anti-debug and obfuscation patterns, decryptor functions) and
 * a decoder for text the user pastes.
 */
/** "1 finding", "2 findings". */
internal fun counted(n: Int, noun: String): String = "$n $noun" + if (n == 1) "" else "s"

@Composable
internal fun DeobfToolkitSheet(viewModel: ELFTraceViewModel, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    var tab by rememberSaveable { mutableStateOf(0) }
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            shape = RoundedCornerShape(18.dp),
            color = colors.surface,
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 14.dp)
                .heightIn(max = dialogMaxHeight())
        ) {
            Column(Modifier.fillMaxWidth().padding(14.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            tr("Deobfuscation toolkit"),
                            color = colors.primary,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold, modifier = Modifier.heading()
                        )
                        Text(
                            "String decoder · stack strings · anti-debug, obfuscation, flattening and fake branches",
                            color = colors.textSecondary,
                            fontSize = SmallText
                        )
                    }
                    IconButton(onClick = onDismiss, modifier = Modifier.touchIconSize()) {
                        Icon(Icons.Default.Close, contentDescription = tr("Close"), tint = colors.textSecondary)
                    }
                }
                Spacer(Modifier.height(8.dp))
                // Wraps, so that no tab hides past the edge of a narrow screen.
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf("Auto", "Decoder", "Stack strings", "Patterns", "Flattening", "Fake branches")
                        .forEachIndexed { index, label ->
                            ChoiceChip(label = label, selected = tab == index, onClick = { tab = index })
                        }
                }
                Spacer(Modifier.height(8.dp))
                when (tab) {
                    0 -> AutoScanTab(viewModel, onDismiss)
                    1 -> StringDecoderTab(viewModel)
                    2 -> ScanResults(viewModel) { report -> StackStringList(viewModel, report, onDismiss) }
                    3 -> ScanResults(viewModel) { report -> PatternList(viewModel, report, onDismiss) }
                    else -> {
                        val current by viewModel.currentAddress.collectAsState()
                        val open: (Long) -> Unit = {
                            openInDisasm(viewModel, it)
                            onDismiss()
                        }
                        if (tab == 4) {
                            FlatteningTab(viewModel.flattening, current, open)
                        } else {
                            FoldingTab(viewModel.folding, current, open)
                        }
                    }
                }
            }
        }
    }
}

/**
 * The scan behind the two result tabs: started when there is none, without
 * patching anything, since the user only asked to look.
 */
@Composable
private fun ColumnScope.ScanResults(
    viewModel: ELFTraceViewModel,
    content: @Composable ColumnScope.(DeobfReport) -> Unit
) {
    val state by viewModel.insights.deobf.state.collectAsState()
    LaunchedEffect(state) { if (state == Load.Idle) viewModel.insights.scanDeobf(autoPatch = false) }
    StaleNotice(viewModel)
    LoadContent(state, "Scanning the code…", { viewModel.insights.scanDeobf(autoPatch = false) }) { report ->
        content(report)
    }
}

@Composable
private fun StaleNotice(viewModel: ELFTraceViewModel) {
    val stale by viewModel.insights.deobfStale.collectAsState()
    if (!stale) return
    val colors = LocalELFTraceColors.current
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(bottom = 4.dp)) {
        Text(
            "The code changed since this scan.",
            color = colors.annotation, fontSize = 11.sp, modifier = Modifier.weight(1f)
        )
        SmallAction("Scan again", colors.primary) { viewModel.insights.scanDeobf(autoPatch = false) }
    }
}

@Composable
private fun ColumnScope.AutoScanTab(viewModel: ELFTraceViewModel, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val state by viewModel.insights.deobf.state.collectAsState()
    val autoOpen by viewModel.autoDeobfOnOpen.collectAsState()
    val autoPatch by viewModel.autoDeobfPatch.collectAsState()
    val scanning = state == Load.Busy

    Row(verticalAlignment = Alignment.CenterVertically) {
        Button(
            onClick = { if (scanning) viewModel.insights.deobf.reset() else viewModel.runAutoDeobf() },
            shape = RoundedCornerShape(9.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = colors.primary.copy(alpha = 0.18f),
                contentColor = colors.primary
            )
        ) {
            Text(tr(if (scanning) "Cancel" else "Run Auto Scan"), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
        }
    }
    Row(
        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        SelectableChip("Scan on open", autoOpen, { viewModel.setAutoDeobfOnOpen(!autoOpen) })
        SelectableChip("Auto NOP safe findings", autoPatch, { viewModel.setAutoDeobfPatch(!autoPatch) })
    }
    Spacer(Modifier.height(6.dp))
    if (state == Load.Idle) {
        Text(
            "Run Auto Scan decodes suspicious strings, rebuilds stack strings, looks for anti-debug and " +
                "obfuscation patterns and tries decryptor functions under emulation. With Auto NOP, calls " +
                "that are safe to skip are replaced by NOP; each can be undone.",
            color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.sp
        )
        return
    }
    StaleNotice(viewModel)
    LoadContent(state, "Scanning strings, code and decryptors…", viewModel::runAutoDeobf) { report ->
        AutoReport(viewModel, report, onDismiss)
    }
}

@Composable
private fun ColumnScope.AutoReport(viewModel: ELFTraceViewModel, report: DeobfReport, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    val patched by viewModel.insights.patched.collectAsState()
    Text(
        "${report.decoded.size} decrypted · ${report.emulated.size} emulated · ${report.stack_strings.size} stack · " +
            "${report.patterns.size} patterns" +
            (if (report.decryptors.isNotEmpty()) " · ${counted(report.decryptors.size, "decryptor")}" else "") +
            (if (report.truncated) " · only the start of the code was scanned" else ""),
        color = colors.primary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold
    )
    Spacer(Modifier.height(4.dp))
    if (report.isEmpty) {
        Text("Nothing suspicious found.", color = colors.textSecondary, fontSize = 12.sp)
        return
    }
    LazyColumn(
        modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
        verticalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        if (report.decryptors.isNotEmpty()) {
            item { AutoSectionHeader("Decryptor lab · ${report.decryptors.size} detected") }
            item { DecryptorLab(viewModel, report.decryptors, report.decryptor_inputs) }
        }
        if (report.decoded.isNotEmpty()) {
            item { AutoSectionHeader("Decrypted strings · ${report.decoded.size}") }
            items(report.decoded) { DecodedRow(it, context) }
        }
        if (report.emulated.isNotEmpty()) {
            item { AutoSectionHeader("Emulated decryptor output · ${report.emulated.size}") }
            items(report.emulated) { DecodedRow(it, context) }
        }
        if (report.stack_strings.isNotEmpty()) {
            item { AutoSectionHeader("Stack strings · ${report.stack_strings.size}") }
            items(report.stack_strings) { StackStringRow(viewModel, it, onDismiss) }
        }
        if (report.patterns.isNotEmpty()) {
            item { AutoSectionHeader("Patterns · ${report.patterns.size}") }
            items(report.patterns) { FindingCard(viewModel, it, it.address in patched, onDismiss) }
        }
    }
}

@Composable
private fun ColumnScope.StackStringList(viewModel: ELFTraceViewModel, report: DeobfReport, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Text(
        "${report.stack_strings.size} stack string candidate(s): bytes a function stores on the stack, " +
            "joined into printable runs.",
        color = colors.textSecondary,
        fontSize = SmallText
    )
    Spacer(Modifier.height(6.dp))
    if (report.stack_strings.isEmpty()) {
        Text("No stack strings found.", color = colors.textSecondary, fontSize = 12.sp)
        return
    }
    LazyColumn(
        modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
        verticalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        items(report.stack_strings) { StackStringRow(viewModel, it, onDismiss) }
    }
}

private fun openInDisasm(viewModel: ELFTraceViewModel, address: Long) {
    viewModel.selectFunction(address, "")
    viewModel.codeSubTab.value = 0
    viewModel.navigateTo(Screen.Code)
}

private fun copy(context: Context, text: String, label: String) {
    Clipboard.copy(context, text, label)
    Messages.show("Copied")
}

@Composable
private fun StackStringRow(viewModel: ELFTraceViewModel, item: DeobfStackString, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(colors.card)
            .clickable {
                openInDisasm(viewModel, item.address)
                onDismiss()
            }
            .padding(horizontal = 9.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                "0x%08X".format(item.address),
                color = colors.address, fontFamily = LocalCodeFontFamily.current, fontSize = SmallText
            )
            Text(
                item.text,
                color = colors.textPrimary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 11.5.sp,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis
            )
        }
        CopyButton { copy(context, item.text, "Stack string") }
    }
}

@Composable
private fun CopyButton(onClick: () -> Unit) {
    IconButton(onClick = onClick, modifier = Modifier.touchIconSize()) {
        Icon(
            Icons.Default.ContentCopy,
            contentDescription = tr("Copy"),
            tint = LocalELFTraceColors.current.textSecondary,
            modifier = Modifier.size(15.dp)
        )
    }
}

@Composable
private fun FindingCard(viewModel: ELFTraceViewModel, finding: DeobfFinding, patched: Boolean, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    Column(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(colors.card)
            .padding(horizontal = 9.dp, vertical = 7.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                finding.kind,
                color = colors.annotation,
                fontSize = SmallText,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.weight(1f)
            )
            if (patched) Text(tr("PATCHED"), color = colors.address, fontSize = SmallText, fontWeight = FontWeight.Bold)
        }
        Text(finding.title, color = colors.textPrimary, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)
        Text(
            finding.detail,
            color = colors.textSecondary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = SmallText,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(Modifier.height(4.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            if (finding.patchable && !patched) {
                SmallAction("Patch NOP", colors.primary) {
                    viewModel.insights.patchFindings(listOf(finding.address)) { done ->
                        val message = if (done > 0) "NOP patched at 0x%08X".format(finding.address) else "Patch failed"
                        Messages.show(message)
                    }
                }
            }
            // A marker string is data: there is no instruction to show.
            if (finding.kind != "Anti-debug string") {
                SmallAction("Disasm", colors.textSecondary) {
                    openInDisasm(viewModel, finding.address)
                    onDismiss()
                }
            }
            SmallAction("Copy", colors.textSecondary) {
                copy(context, "0x%08X  %s  %s".format(finding.address, finding.title, finding.detail), "Deobf finding")
            }
        }
    }
}

@Composable
private fun ColumnScope.PatternList(viewModel: ELFTraceViewModel, report: DeobfReport, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    val patched by viewModel.insights.patched.collectAsState()
    var confirm by remember { mutableStateOf<List<DeobfFinding>?>(null) }
    val open = report.patterns.filter { it.patchable && it.address !in patched }
    val safe = open.filter { it.safe }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            "${counted(report.patterns.size, "finding")} · ${open.size} patchable",
            color = colors.textSecondary,
            fontSize = SmallText,
            modifier = Modifier.weight(1f)
        )
        if (safe.isNotEmpty()) SmallAction(tr("NOP safe (%s)", safe.size), colors.primary) { confirm = safe }
        if (open.size > safe.size) SmallAction("NOP all", colors.fault) { confirm = open }
    }
    Spacer(Modifier.height(4.dp))
    if (report.patterns.isEmpty()) {
        Text("No anti-debug or obfuscation patterns found.", color = colors.textSecondary, fontSize = 12.sp)
    } else {
        LazyColumn(
            modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
            verticalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            items(report.patterns) { FindingCard(viewModel, it, it.address in patched, onDismiss) }
        }
    }
    confirm?.let { chosen ->
        val risky = chosen.count { !it.safe }
        AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text(tr("Replace %s instruction(s) with NOP?", chosen.size)) },
            text = {
                Text(
                    if (risky == 0) {
                        "These only skip anti-debug checks. Every patch can be undone."
                    } else {
                        "$risky of them are not safe to skip: the program may misbehave or crash without " +
                            "them. Every patch can be undone."
                    }
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirm = null
                    viewModel.insights.patchFindings(chosen.map { it.address }) { done ->
                        Messages.show("$done of ${chosen.size} patched")
                    }
                }) { Text(tr("Patch")) }
            },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text(tr("Cancel")) } }
        )
    }
}

@Composable
private fun DecryptorLab(viewModel: ELFTraceViewModel, candidates: List<DeobfCandidate>, inputs: List<String>) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    val running by viewModel.decryptorRunning.collectAsState()
    val result by viewModel.decryptorResult.collectAsState()
    var selected by remember(candidates) { mutableStateOf(candidates.first()) }
    var input by remember(inputs) { mutableStateOf(inputs.firstOrNull() ?: "hello") }
    var mode by remember { mutableStateOf("buffer") }
    var hexInput by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(colors.card)
            .padding(horizontal = 10.dp, vertical = 9.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        Text(
            "Pick a detected decryptor, give it a ciphertext and run it under Unicorn. Buffer mode decrypts " +
                "in place (buf, len); Stack mode passes a C string in x0 and reads the string it returns.",
            color = colors.textSecondary, fontSize = SmallText, lineHeight = 14.sp
        )
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            candidates.forEach { candidate ->
                ChoiceChip(
                    label = candidate.name.take(22),
                    selected = selected.address == candidate.address,
                    onClick = {
                        selected = candidate
                        viewModel.clearDecryptorResult()
                    }
                )
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            SelectableChip("Buffer", mode == "buffer", {
                mode = "buffer"
                viewModel.clearDecryptorResult()
            })
            SelectableChip("Stack", mode == "stack", {
                mode = "stack"
                hexInput = false
                viewModel.clearDecryptorResult()
            })
            SelectableChip("Hex input", hexInput, {
                if (mode == "buffer") {
                    hexInput = !hexInput
                    viewModel.clearDecryptorResult()
                }
            })
            Text(
                "0x%08X".format(selected.address),
                color = colors.address, fontFamily = LocalCodeFontFamily.current, fontSize = SmallText
            )
        }
        OutlinedTextField(
            value = input,
            onValueChange = { input = it },
            label = { Text(tr(if (hexInput) "Ciphertext (hex)" else "Ciphertext")) },
            placeholder = { Text(if (hexInput) "41 42 00" else tr("encrypted text")) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = colors.primary,
                unfocusedBorderColor = colors.border,
                focusedTextColor = colors.textPrimary,
                unfocusedTextColor = colors.textPrimary
            )
        )
        if (inputs.isNotEmpty()) {
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(5.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(tr("Samples"), color = colors.textSecondary, fontSize = SmallText)
                inputs.forEach { sample ->
                    SmallAction(sample.take(16), colors.primary) {
                        input = sample
                        hexInput = false
                        viewModel.clearDecryptorResult()
                    }
                }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Button(
                onClick = { viewModel.tryDecryptor(selected, input, mode, hexInput) },
                enabled = !running && input.isNotBlank(),
                shape = RoundedCornerShape(8.dp),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.primary.copy(alpha = 0.18f),
                    contentColor = colors.primary
                )
            ) {
                Text(tr(if (running) "Running…" else "Run decryptor"), fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold)
            }
            Spacer(Modifier.width(8.dp))
            Text(
                if (mode == "buffer") "in-place buffer (buf, len)" else "C string in x0, reads returned string",
                color = colors.textSecondary, fontSize = SmallText
            )
        }
        result?.let { DecryptorResultCard(it, context) }
    }
}

@Composable
private fun DecryptorResultCard(res: DecryptorRun, context: Context) {
    val colors = LocalELFTraceColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(colors.bg)
            .padding(horizontal = 8.dp, vertical = 7.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        val outText = res.outputText
        if (outText != null) {
            Text(
                "OUTPUT · ${res.candidate.name} · ${res.mode}",
                color = colors.primary, fontSize = SmallText, fontWeight = FontWeight.Bold
            )
            Text(
                outText,
                color = colors.textPrimary, fontFamily = LocalCodeFontFamily.current,
                fontSize = 12.sp, lineHeight = 16.sp
            )
            SmallAction("Copy output", colors.primary) { copy(context, outText, "Decryptor output") }
        } else if (!res.failed) {
            Text(tr("No printable output"), color = colors.textSecondary, fontSize = 11.sp)
        }
        res.outputHex?.let { hex ->
            Text(
                "HEX ${if (hex.length > 160) hex.take(160) + "…" else hex}",
                color = colors.textSecondary, fontFamily = LocalCodeFontFamily.current,
                fontSize = SmallText, lineHeight = 13.sp
            )
        }
        if (res.note.isNotBlank()) {
            Text(
                res.note,
                color = if (res.failed) colors.fault else colors.textSecondary,
                fontSize = SmallText, lineHeight = 13.5.sp
            )
        }
        if (res.imports.isNotEmpty()) {
            Text(
                "Imports: ${res.imports.joinToString(", ")}",
                color = colors.textSecondary, fontSize = SmallText, lineHeight = 13.sp
            )
        }
    }
}

@Composable
internal fun AutoSectionHeader(text: String) {
    Text(
        text,
        color = LocalELFTraceColors.current.primary,
        fontSize = SmallText,
        fontWeight = FontWeight.Bold,
        modifier = Modifier.padding(top = 4.dp, bottom = 1.dp)
    )
}

@Composable
private fun DecodedRow(item: DeobfDecoded, context: Context) {
    val colors = LocalELFTraceColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(colors.card)
            .padding(horizontal = 9.dp, vertical = 7.dp),
        verticalAlignment = Alignment.Top
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                "0x%08X · %s".format(item.address, item.label),
                color = colors.primary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = SmallText,
                fontWeight = FontWeight.SemiBold
            )
            Text(
                "enc: ${item.original.take(80)}",
                color = colors.textSecondary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = SmallText,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(2.dp))
            Text(
                item.text,
                color = colors.textPrimary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 11.5.sp,
                maxLines = 4,
                overflow = TextOverflow.Ellipsis
            )
        }
        CopyButton { copy(context, item.text, "Decoded string") }
    }
}

@Composable
private fun ColumnScope.StringDecoderTab(viewModel: ELFTraceViewModel) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    var input by rememberSaveable { mutableStateOf("") }
    var inputHex by rememberSaveable { mutableStateOf(false) }
    var mode by rememberSaveable { mutableStateOf("XOR") }
    var keyInput by rememberSaveable { mutableStateOf("") }
    var bruteTwo by rememberSaveable { mutableStateOf(false) }
    val state by viewModel.insights.decoder.state.collectAsState()

    fun decode() {
        viewModel.insights.decoder.run(
            Gson().toJson(
                mapOf(
                    "input" to input,
                    "mode" to mode.lowercase(),
                    "key" to keyInput,
                    "hex" to inputHex,
                    "brute_two" to bruteTwo
                )
            )
        )
    }

    Text(tr("Input (text, hex or base64)"), color = colors.textSecondary, fontSize = SmallText)
    Spacer(Modifier.height(4.dp))
    Box(
        Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp, max = 120.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(colors.card)
            .border(1.dp, colors.border, RoundedCornerShape(10.dp))
            .padding(10.dp)
    ) {
        BasicTextField(
            value = input,
            onValueChange = { input = it },
            textStyle = TextStyle(color = colors.textPrimary, fontFamily = LocalCodeFontFamily.current, fontSize = 12.sp),
            cursorBrush = SolidColor(colors.primary),
            modifier = Modifier.fillMaxWidth(),
            decorationBox = { inner ->
                if (input.isEmpty()) {
                    Text("e.g. 4A 6F 68 6E or SGVsbG8= or raw text", color = colors.textSecondary, fontSize = 11.sp)
                }
                inner()
            }
        )
    }
    Spacer(Modifier.height(6.dp))
    Row(
        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        listOf("XOR", "RC4", "Base64", "Hex").forEach { m ->
            ChoiceChip(label = m, selected = mode == m, onClick = { mode = m })
        }
        ChoiceChip(label = "Hex input", selected = inputHex, onClick = { inputHex = !inputHex })
    }
    Spacer(Modifier.height(6.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
        OutlinedTextField(
            value = keyInput,
            onValueChange = { keyInput = it },
            singleLine = true,
            label = { Text(tr(if (mode == "RC4") "RC4 key (text or hex:..)" else "XOR key (empty = brute force)"), fontSize = 11.sp) },
            textStyle = TextStyle(color = colors.textPrimary, fontFamily = LocalCodeFontFamily.current, fontSize = 12.sp),
            modifier = Modifier.weight(1f),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = colors.primary,
                unfocusedBorderColor = colors.border,
                focusedTextColor = colors.textPrimary,
                unfocusedTextColor = colors.textPrimary,
                cursorColor = colors.primary
            )
        )
        Spacer(Modifier.width(8.dp))
        Button(
            onClick = { decode() },
            enabled = input.isNotBlank() && state != Load.Busy,
            shape = RoundedCornerShape(9.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = colors.primary.copy(alpha = 0.18f),
                contentColor = colors.primary
            )
        ) {
            Text(tr("Decode"), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
        }
    }
    if (mode == "XOR" && keyInput.isBlank()) {
        Spacer(Modifier.height(4.dp))
        ChoiceChip(
            label = if (bruteTwo) "Brute force 2-byte" else "Brute force 1-byte",
            selected = bruteTwo,
            onClick = { bruteTwo = !bruteTwo }
        )
    }
    Spacer(Modifier.height(4.dp))
    if (state == Load.Idle) return
    LoadContent(state, "Decoding…", ::decode) { reply ->
        Text(reply.status, color = colors.textSecondary, fontSize = SmallText)
        Spacer(Modifier.height(6.dp))
        LazyColumn(
            modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
            verticalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            items(reply.results) { result ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(colors.card)
                        .padding(horizontal = 9.dp, vertical = 7.dp),
                    verticalAlignment = Alignment.Top
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            result.label,
                            color = colors.primary,
                            fontSize = SmallText,
                            fontWeight = FontWeight.SemiBold,
                            fontFamily = LocalCodeFontFamily.current
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            result.text,
                            color = colors.textPrimary,
                            fontSize = 11.5.sp,
                            fontFamily = LocalCodeFontFamily.current,
                            maxLines = 6,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    CopyButton { copy(context, result.text, "Decoded string") }
                }
            }
        }
    }
}

@Composable
internal fun SmallAction(label: String, tint: Color, onClick: () -> Unit) {
    Text(
        tr(label),
        color = tint,
        fontSize = SmallText,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(tint.copy(alpha = 0.12f))
            .clickable(onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 4.dp)
    )
}
