package io.elftrace.app.ui.screens

import android.util.Base64 as AndroidBase64
import android.widget.Toast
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.elftrace.app.core.Clipboard
import io.elftrace.app.core.models.FullListing
import io.elftrace.app.core.models.Instruction
import io.elftrace.app.core.models.SymsDTO
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.DecryptorRun
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.EmuCandidate
import io.elftrace.app.viewmodel.Screen
import java.util.TreeMap
import kotlin.math.abs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Deobfuscation toolkit: decode obfuscated strings (XOR brute force, RC4,
 * Base64/Hex), reconstruct stack strings from instruction streams, and find
 * anti-debug / OLLVM-style patterns with one-tap NOP patching.
 */
@Composable
internal fun DeobfToolkitSheet(viewModel: ELFTraceViewModel, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    var tab by remember { mutableStateOf(0) }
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
                            "Deobfuscation toolkit",
                            color = colors.primary,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            "String decoder · stack strings · anti-debug / OLLVM patterns",
                            color = colors.textSecondary,
                            fontSize = 10.5.sp
                        )
                    }
                    IconButton(onClick = onDismiss, modifier = Modifier.size(36.dp)) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = colors.textSecondary)
                    }
                }
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf("Auto", "Strings", "Stack strings", "Patterns").forEachIndexed { index, label ->
                        ChoiceChip(label = label, selected = tab == index, onClick = { tab = index })
                    }
                }
                Spacer(Modifier.height(8.dp))
                when (tab) {
                    0 -> AutoScanTab(viewModel, onDismiss = onDismiss)
                    1 -> StringDecoderTab()
                    2 -> StackStringsTab(viewModel)
                    else -> PatternScanTab(viewModel, onDismiss = onDismiss)
                }
            }
        }
    }
}

@Composable
private fun AutoScanTab(viewModel: ELFTraceViewModel, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    val report by viewModel.deobfReport.collectAsState()
    val scanning by viewModel.deobfScanning.collectAsState()
    val autoOpen by viewModel.autoDeobfOnOpen.collectAsState()
    val autoPatch by viewModel.autoDeobfPatch.collectAsState()

    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Button(
                onClick = { viewModel.runAutoDeobf() },
                enabled = !scanning,
                shape = RoundedCornerShape(9.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.primary.copy(alpha = 0.18f),
                    contentColor = colors.primary
                )
            ) {
                if (scanning) {
                    CircularProgressIndicator(modifier = Modifier.size(13.dp), strokeWidth = 2.dp, color = colors.primary)
                    Spacer(Modifier.width(6.dp))
                    Text("Scanning…", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                } else {
                    Text("Run Auto Scan", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }
            }
            Spacer(Modifier.width(8.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    if (autoOpen) "Auto scan on open: ON" else "Auto scan on open: OFF",
                    color = colors.textSecondary, fontSize = 10.sp
                )
                Text(
                    if (autoPatch) "Auto NOP safe findings: ON" else "Auto NOP safe findings: OFF",
                    color = colors.textSecondary, fontSize = 10.sp
                )
            }
        }
        Spacer(Modifier.height(6.dp))
        val rep = report
        if (scanning) {
            Text(
                "Decoding strings, scanning stack frames, patterns and trying decryptor emulation…",
                color = colors.textSecondary, fontSize = 11.sp
            )
        } else if (rep == null) {
            Text(
                "Tap Run Auto Scan to decode suspicious strings (base64/hex/XOR), reconstruct stack strings, find anti-debug/OLLVM patterns and try detected decryptor functions under emulation. Enable auto scan in Settings → Deobfuscation.",
                color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.sp
            )
        } else {
            val summary = buildString {
                append("${rep.decoded.size} decrypted · ${rep.emulated.size} emulated · ${rep.stackStrings.size} stack · ${rep.patterns.size} patterns")
                if (rep.decryptors.isNotEmpty()) append(" · ${rep.decryptors.size} decryptors")
            }
            Text(
                summary,
                color = colors.primary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(4.dp))
            if (rep.total == 0 && rep.decryptors.isEmpty()) {
                Text("Nothing suspicious found.", color = colors.textSecondary, fontSize = 12.sp)
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
                    verticalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    if (rep.decryptors.isNotEmpty()) {
                        item { AutoSectionHeader("Decryptor lab · ${rep.decryptors.size} detected") }
                        item { DecryptorLab(viewModel, rep.decryptors, rep.decryptorInputs) }
                    }
                    if (rep.decoded.isNotEmpty()) {
                        item { AutoSectionHeader("Decrypted strings · ${rep.decoded.size}") }
                        items(rep.decoded) { item -> DecodedRow(item, colors, context) }
                    }
                    if (rep.emulated.isNotEmpty()) {
                        item { AutoSectionHeader("Emulated decryptor output · ${rep.emulated.size}") }
                        items(rep.emulated) { item -> DecodedRow(item, colors, context) }
                    }
                    if (rep.stackStrings.isNotEmpty()) {
                        item { AutoSectionHeader("Stack strings · ${rep.stackStrings.size}") }
                        items(rep.stackStrings) { item ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(colors.card)
                                    .padding(horizontal = 9.dp, vertical = 7.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        "0x%08X".format(item.address),
                                        color = colors.address,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 10.sp
                                    )
                                    Text(
                                        item.text,
                                        color = colors.textPrimary,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.5.sp,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                IconButton(
                                    onClick = {
                                        Clipboard.copy(context, item.text, "Stack string")
                                        Toast.makeText(context, "Copied", Toast.LENGTH_SHORT).show()
                                    },
                                    modifier = Modifier.size(32.dp)
                                ) {
                                    Icon(
                                        Icons.Default.ContentCopy,
                                        contentDescription = "Copy",
                                        tint = colors.textSecondary,
                                        modifier = Modifier.size(15.dp)
                                    )
                                }
                            }
                        }
                    }
                    if (rep.patterns.isNotEmpty()) {
                        item { AutoSectionHeader("Patterns · ${rep.patterns.size}") }
                        items(rep.patterns) { finding ->
                            Column(
                                Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(colors.card)
                                    .padding(horizontal = 9.dp, vertical = 7.dp)
                            ) {
                                Text(
                                    finding.kind + if (finding.patched) " · PATCHED" else "",
                                    color = if (finding.patched) colors.address else colors.annotation,
                                    fontSize = 9.5.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    finding.title,
                                    color = colors.textPrimary,
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.Medium
                                )
                                Text(
                                    finding.detail,
                                    color = colors.textSecondary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Spacer(Modifier.height(4.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    if (finding.patchable && !finding.patched) {
                                        SmallAction("Patch NOP", colors.primary) {
                                            viewModel.patchDeobfFinding(finding) { ok ->
                                                Toast.makeText(
                                                    context,
                                                    if (ok) "NOP patched at 0x%08X".format(finding.address) else "Patch failed",
                                                    Toast.LENGTH_SHORT
                                                ).show()
                                            }
                                        }
                                    }
                                    if (finding.kind != "Anti-debug string") {
                                        SmallAction("Disasm", colors.textSecondary) {
                                            viewModel.selectFunction(finding.address, "")
                                            viewModel.codeSubTab.value = 0
                                            viewModel.navigateTo(Screen.Code)
                                            onDismiss()
                                        }
                                    }
                                    SmallAction("Copy", colors.textSecondary) {
                                        Clipboard.copy(
                                            context,
                                            "0x%08X  %s  %s".format(finding.address, finding.title, finding.detail),
                                            "Deobf finding"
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

@Composable
private fun DecryptorLab(
    viewModel: ELFTraceViewModel,
    candidates: List<EmuCandidate>,
    inputs: List<String>
) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    val running by viewModel.decryptorRunning.collectAsState()
    val result by viewModel.decryptorResult.collectAsState()
    var selected by remember(candidates) { mutableStateOf(candidates.first()) }
    var input by remember(inputs) { mutableStateOf(inputs.firstOrNull() ?: "hello") }
    var mode by remember { mutableStateOf("buffer") }
    var hexInput by remember { mutableStateOf(false) }
    val fieldColors = OutlinedTextFieldDefaults.colors(
        focusedBorderColor = colors.primary,
        unfocusedBorderColor = colors.border,
        focusedTextColor = colors.textPrimary,
        unfocusedTextColor = colors.textPrimary
    )

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(colors.card)
            .padding(horizontal = 10.dp, vertical = 9.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        Text(
            "Pick a detected decryptor, give it a ciphertext and run it under Unicorn. Buffer mode decrypts in place (buf, len); Stack mode passes a C string in x0 and reads the string it returns.",
            color = colors.textSecondary, fontSize = 10.5.sp, lineHeight = 14.sp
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
                color = colors.address,
                fontFamily = FontFamily.Monospace,
                fontSize = 9.5.sp
            )
        }
        OutlinedTextField(
            value = input,
            onValueChange = { input = it },
            label = { Text(if (hexInput) "Ciphertext (hex)" else "Ciphertext") },
            placeholder = { Text(if (hexInput) "41 42 00" else "encrypted text") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            colors = fieldColors
        )
        if (inputs.isNotEmpty()) {
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(5.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Samples", color = colors.textSecondary, fontSize = 9.5.sp)
                inputs.take(4).forEach { sample ->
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
                if (running) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(12.dp),
                        strokeWidth = 2.dp,
                        color = colors.primary
                    )
                    Spacer(Modifier.width(6.dp))
                }
                Text(
                    if (running) "Running…" else "Run decryptor",
                    fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold
                )
            }
            Spacer(Modifier.width(8.dp))
            Text(
                if (mode == "buffer") "in-place buffer (buf, len)" else "C string in x0, reads returned string",
                color = colors.textSecondary, fontSize = 9.5.sp
            )
        }
        val res = result
        if (res != null) {
            DecryptorResultCard(res, colors, context)
        }
    }
}

@Composable
private fun DecryptorResultCard(
    res: DecryptorRun,
    colors: ELFTraceColors,
    context: android.content.Context
) {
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
                "OUTPUT · ${res.candidate.name} · ${if (res.mode == "stack") "stack" else "buffer"}",
                color = colors.primary, fontSize = 9.5.sp, fontWeight = FontWeight.Bold
            )
            Text(
                outText,
                color = colors.textPrimary, fontFamily = FontFamily.Monospace,
                fontSize = 12.sp, lineHeight = 16.sp
            )
            SmallAction("Copy output", colors.primary) {
                Clipboard.copy(context, outText, "Decryptor output")
                Toast.makeText(context, "Copied", Toast.LENGTH_SHORT).show()
            }
        } else if (!res.failed) {
            Text("No printable output", color = colors.textSecondary, fontSize = 11.sp)
        }
        res.outputHex?.let { hex ->
            Text(
                "HEX ${if (hex.length > 160) hex.take(160) + "…" else hex}",
                color = colors.textSecondary, fontFamily = FontFamily.Monospace,
                fontSize = 9.5.sp, lineHeight = 13.sp
            )
        }
        if (res.note.isNotBlank()) {
            Text(
                res.note,
                color = if (res.failed) colors.fault else colors.textSecondary,
                fontSize = 10.sp, lineHeight = 13.5.sp
            )
        }
        if (res.imports.isNotEmpty()) {
            Text(
                "Imports: ${res.imports.joinToString(", ")}",
                color = colors.textSecondary, fontSize = 9.5.sp, lineHeight = 13.sp
            )
        }
    }
}

@Composable
private fun AutoSectionHeader(text: String) {
    Text(
        text,
        color = LocalELFTraceColors.current.primary,
        fontSize = 10.sp,
        fontWeight = FontWeight.Bold,
        modifier = Modifier.padding(top = 4.dp, bottom = 1.dp)
    )
}

@Composable
private fun DecodedRow(
    item: io.elftrace.app.viewmodel.DeobfDecoded,
    colors: ELFTraceColors,
    context: android.content.Context
) {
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
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                fontWeight = FontWeight.SemiBold
            )
            Text(
                "enc: ${item.original.take(80)}",
                color = colors.textSecondary,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(2.dp))
            Text(
                item.text,
                color = colors.textPrimary,
                fontFamily = FontFamily.Monospace,
                fontSize = 11.5.sp,
                maxLines = 4,
                overflow = TextOverflow.Ellipsis
            )
        }
        IconButton(
            onClick = {
                Clipboard.copy(context, item.text, "Decoded string")
                Toast.makeText(context, "Copied", Toast.LENGTH_SHORT).show()
            },
            modifier = Modifier.size(32.dp)
        ) {
            Icon(
                Icons.Default.ContentCopy,
                contentDescription = "Copy",
                tint = colors.textSecondary,
                modifier = Modifier.size(15.dp)
            )
        }
    }
}

internal data class DecodeResult(val label: String, val text: String)

@Composable
private fun StringDecoderTab() {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val scope = rememberCoroutineScope()
    var input by remember { mutableStateOf("") }
    var inputHex by remember { mutableStateOf(false) }
    var mode by remember { mutableStateOf("XOR") }
    var keyInput by remember { mutableStateOf("") }
    var bruteTwo by remember { mutableStateOf(false) }
    var results by remember { mutableStateOf<List<DecodeResult>>(emptyList()) }
    var status by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }

    fun decode() {
        if (input.isBlank()) {
            status = "Paste a string, hex or base64 first"
            results = emptyList()
            return
        }
        busy = true
        scope.launch {
            val computed = withContext(Dispatchers.Default) {
                runCatching { runDecode(input, inputHex, mode, keyInput, bruteTwo) }.getOrElse {
                    DecodeOutcome(emptyList(), it.message ?: "Decode failed")
                }
            }
            results = computed.results
            status = computed.status
            busy = false
        }
    }

    Column(Modifier.fillMaxWidth()) {
        Text("Input (text, hex or base64)", color = colors.textSecondary, fontSize = 10.5.sp)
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
                textStyle = TextStyle(
                    color = colors.textPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp
                ),
                cursorBrush = SolidColor(colors.primary),
                modifier = Modifier.fillMaxWidth(),
                decorationBox = { inner ->
                    if (input.isEmpty()) {
                        Text(
                            "e.g. 4A 6F 68 6E or SGVsbG8= or raw text",
                            color = colors.textSecondary,
                            fontSize = 11.sp
                        )
                    }
                    inner()
                }
            )
        }
        Spacer(Modifier.height(6.dp))
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("XOR", "RC4", "Base64", "Hex").forEach { m ->
                ChoiceChip(label = m, selected = mode == m, onClick = { mode = m })
            }
            ChoiceChip(
                label = "Hex input",
                selected = inputHex,
                onClick = { inputHex = !inputHex }
            )
        }
        Spacer(Modifier.height(6.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = keyInput,
                onValueChange = { keyInput = it },
                singleLine = true,
                label = { Text(if (mode == "RC4") "RC4 key (text or hex:0x..)" else "XOR key (empty = brute force)", fontSize = 11.sp) },
                textStyle = TextStyle(color = colors.textPrimary, fontFamily = FontFamily.Monospace, fontSize = 12.sp),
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
                enabled = !busy,
                shape = RoundedCornerShape(9.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.primary.copy(alpha = 0.18f),
                    contentColor = colors.primary
                )
            ) {
                if (busy) {
                    CircularProgressIndicator(modifier = Modifier.size(13.dp), strokeWidth = 2.dp, color = colors.primary)
                } else {
                    Text("Decode", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }
        if (mode == "XOR" && keyInput.isBlank()) {
            Spacer(Modifier.height(4.dp))
            ChoiceChip(
                label = if (bruteTwo) "Brute force 2-byte (slow)" else "Brute force 1-byte",
                selected = bruteTwo,
                onClick = { bruteTwo = !bruteTwo }
            )
        }
        if (status.isNotEmpty()) {
            Spacer(Modifier.height(4.dp))
            Text(status, color = colors.textSecondary, fontSize = 10.5.sp)
        }
        Spacer(Modifier.height(6.dp))
        LazyColumn(
            modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
            verticalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            items(results) { result ->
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
                            fontSize = 10.sp,
                            fontWeight = FontWeight.SemiBold,
                            fontFamily = FontFamily.Monospace
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            result.text,
                            color = colors.textPrimary,
                            fontSize = 11.5.sp,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 6,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    IconButton(
                        onClick = {
                            Clipboard.copy(context, result.text, "Decoded string")
                            Toast.makeText(context, "Copied", Toast.LENGTH_SHORT).show()
                        },
                        modifier = Modifier.size(32.dp)
                    ) {
                        Icon(
                            Icons.Default.ContentCopy,
                            contentDescription = "Copy",
                            tint = colors.textSecondary,
                            modifier = Modifier.size(15.dp)
                        )
                    }
                }
            }
        }
    }
}

private data class DecodeOutcome(val results: List<DecodeResult>, val status: String)

private fun runDecode(
    input: String,
    inputHex: Boolean,
    mode: String,
    keyInput: String,
    bruteTwo: Boolean
): DecodeOutcome {
    val trimmed = input.trim()
    val bytes: ByteArray = when {
        inputHex -> parseHexBytes(trimmed)
            ?: return DecodeOutcome(emptyList(), "Invalid hex input")
        mode == "Base64" -> decodeBase64(trimmed)
            ?: return DecodeOutcome(emptyList(), "Invalid base64 input")
        mode == "Hex" -> parseHexBytes(trimmed)
            ?: return DecodeOutcome(emptyList(), "Invalid hex input")
        else -> {
            // Auto-detect: base64 or hex if it looks encoded, else raw text.
            val hex = parseHexBytes(trimmed)?.takeIf { trimmed.any { c -> c == ' ' || c == ',' || c == ':' } || trimmed.startsWith("0x", true) }
            hex ?: (if (looksBase64(trimmed)) decodeBase64(trimmed) else null) ?: trimmed.toByteArray(Charsets.UTF_8)
        }
    }
    if (bytes.isEmpty()) return DecodeOutcome(emptyList(), "Empty input")

    return when (mode) {
        "Base64" -> DecodeOutcome(
            listOf(
                DecodeResult("Base64 decoded (${bytes.size} bytes)", renderText(bytes)),
                DecodeResult("Hex", bytes.joinToString(" ") { "%02x".format(it.toInt() and 0xFF) })
            ),
            "Decoded ${bytes.size} bytes"
        )
        "Hex" -> DecodeOutcome(
            listOf(
                DecodeResult("Hex decoded (${bytes.size} bytes)", renderText(bytes)),
                DecodeResult("Base64", AndroidBase64.encodeToString(bytes, AndroidBase64.NO_WRAP))
            ),
            "Decoded ${bytes.size} bytes"
        )
        "RC4" -> {
            if (keyInput.isBlank()) {
                DecodeOutcome(emptyList(), "RC4 needs a key (text or hex:0x..)")
            } else {
                val key = parseKey(keyInput)
                val out = rc4(bytes, key)
                DecodeOutcome(
                    listOf(
                        DecodeResult("RC4 key ${renderKey(key)} (${out.size} bytes)", renderText(out)),
                        DecodeResult("Hex", out.joinToString(" ") { "%02x".format(it.toInt() and 0xFF) })
                    ),
                    "RC4 decrypted ${out.size} bytes"
                )
            }
        }
        else -> {
            if (keyInput.isNotBlank()) {
                val key = parseKey(keyInput)
                val out = xorRepeating(bytes, key)
                DecodeOutcome(
                    listOf(DecodeResult("XOR key ${renderKey(key)}", renderText(out))),
                    "XOR with ${key.size}-byte key"
                )
            } else if (bruteTwo && bytes.size <= 2048) {
                val top = bruteXorTwo(bytes)
                DecodeOutcome(top, "Brute forced 65536 2-byte XOR keys")
            } else {
                val top = bruteXorSingle(bytes)
                DecodeOutcome(top, "Brute forced 255 single-byte XOR keys")
            }
        }
    }
}

internal fun parseHexBytes(text: String): ByteArray? {
    val clean = text.trim()
        .replace("0x", "", ignoreCase = true)
        .replace(Regex("[\\s,:\\-]"), "")
    if (clean.isEmpty() || clean.length % 2 != 0 || !clean.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
        return null
    }
    return ByteArray(clean.length / 2) {
        clean.substring(it * 2, it * 2 + 2).toInt(16).toByte()
    }
}

internal fun looksBase64(text: String): Boolean =
    text.length >= 4 && text.length % 4 == 0 && text.all {
        it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' || it == '-' || it == '_'
    } && text.any { it.isUpperCase() || it == '+' || it == '/' || it == '=' }

internal fun decodeBase64(text: String): ByteArray? {
    val compact = text.filterNot { it.isWhitespace() }
    return runCatching {
        AndroidBase64.decode(compact, AndroidBase64.DEFAULT or AndroidBase64.URL_SAFE or AndroidBase64.NO_WRAP)
    }.getOrNull()?.takeIf { it.isNotEmpty() }
        ?: runCatching {
            AndroidBase64.decode(compact, AndroidBase64.DEFAULT)
        }.getOrNull()?.takeIf { it.isNotEmpty() }
}

internal fun parseKey(text: String): ByteArray {
    val trimmed = text.trim()
    if (trimmed.startsWith("hex:", true)) {
        return parseHexBytes(trimmed.substring(4)) ?: trimmed.substring(4).toByteArray()
    }
    if (trimmed.startsWith("0x", true) && trimmed.length > 2 && trimmed.length % 2 == 0) {
        parseHexBytes(trimmed)?.let { return it }
    }
    return trimmed.toByteArray(Charsets.UTF_8).takeIf { it.isNotEmpty() } ?: byteArrayOf(0)
}

internal fun renderKey(key: ByteArray): String =
    key.joinToString(" ") { "%02x".format(it.toInt() and 0xFF) }

internal fun renderText(bytes: ByteArray): String {
    val sb = StringBuilder()
    var printable = 0
    for (b in bytes) {
        val v = b.toInt() and 0xFF
        when {
            v == '\n'.code -> sb.append('\n')
            v == '\r'.code -> Unit
            v == '\t'.code -> sb.append('\t')
            v in 0x20..0x7E -> {
                sb.append(v.toChar())
                printable++
            }
            else -> sb.append("\\x").append("%02x".format(v))
        }
    }
    return sb.toString()
}

internal fun printableScore(bytes: ByteArray): Float {
    if (bytes.isEmpty()) return 0f
    var score = 0f
    val limit = minOf(bytes.size, 4096)
    for (i in 0 until limit) {
        val v = bytes[i].toInt() and 0xFF
        score += when {
            v in 0x61..0x7A -> 2.2f
            v in 0x41..0x5A -> 1.9f
            v == ' '.code -> 2.0f
            v in 0x30..0x39 -> 1.4f
            v in 0x20..0x7E -> 1.0f
            v == '\n'.code || v == '\t'.code -> 0.3f
            else -> -4.0f
        }
    }
    return score / limit
}

internal fun xorRepeating(bytes: ByteArray, key: ByteArray): ByteArray {
    if (key.isEmpty()) return bytes
    return ByteArray(bytes.size) { i -> (bytes[i].toInt() xor key[i % key.size].toInt()).toByte() }
}

internal fun bruteXorSingle(bytes: ByteArray): List<DecodeResult> {
    val scored = (1..255).map { key ->
        val out = ByteArray(bytes.size) { i -> (bytes[i].toInt() xor key).toByte() }
        key to (out to printableScore(out))
    }.sortedByDescending { it.second.second }.take(15)
    return scored.map { (key, pair) ->
        val keyLabel = if (key in 0x20..0x7E) "0x%02x '%c'".format(key, key) else "0x%02x".format(key)
        DecodeResult("XOR $keyLabel  (score %.2f)".format(pair.second), renderText(pair.first))
    }
}

internal fun bruteXorTwo(bytes: ByteArray): List<DecodeResult> {
    val sample = if (bytes.size > 256) bytes.copyOf(256) else bytes
    val scored = ArrayList<Triple<Int, Int, Float>>(1024)
    for (a in 0..255) {
        for (b in 0..255) {
            var score = 0f
            for (i in sample.indices) {
                val k = if (i and 1 == 0) a else b
                val v = (sample[i].toInt() xor k) and 0xFF
                score += when {
                    v in 0x61..0x7A -> 2.2f
                    v in 0x41..0x5A -> 1.9f
                    v == ' '.code -> 2.0f
                    v in 0x30..0x39 -> 1.4f
                    v in 0x20..0x7E -> 1.0f
                    else -> -4.0f
                }
            }
            scored.add(Triple(a, b, score / sample.size))
        }
    }
    scored.sortByDescending { it.third }
    return scored.take(10).map { (a, b, score) ->
        val key = byteArrayOf(a.toByte(), b.toByte())
        DecodeResult(
            "XOR 2-byte key %02x %02x  (score %.2f)".format(a, b, score),
            renderText(xorRepeating(bytes, key))
        )
    }
}

internal fun rc4(data: ByteArray, key: ByteArray): ByteArray {
    val s = IntArray(256) { it }
    var j = 0
    for (i in 0 until 256) {
        j = (j + s[i] + (key[i % key.size].toInt() and 0xFF)) and 0xFF
        val tmp = s[i]; s[i] = s[j]; s[j] = tmp
    }
    var i = 0
    j = 0
    return ByteArray(data.size) { idx ->
        i = (i + 1) and 0xFF
        j = (j + s[i]) and 0xFF
        val tmp = s[i]; s[i] = s[j]; s[j] = tmp
        val k = s[(s[i] + s[j]) and 0xFF]
        (data[idx].toInt() xor k).toByte()
    }
}

// ---------------------------------------------------------------------------
// Stack strings
// ---------------------------------------------------------------------------

data class StackString(val address: Long, val text: String)

@Composable
private fun StackStringsTab(viewModel: ELFTraceViewModel) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    val fullListing by viewModel.fullListing.collectAsState()
    var results by remember { mutableStateOf<List<StackString>?>(null) }
    LaunchedEffect(fullListing) {
        val listing = fullListing ?: return@LaunchedEffect
        results = null
        results = withContext(Dispatchers.Default) { scanStackStrings(listing) }
    }
    LaunchedEffect(Unit) {
        if (viewModel.fullListing.value == null) viewModel.loadFullListing()
    }

    Column(Modifier.fillMaxWidth()) {
        val found = results
        if (found == null) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = colors.primary)
                Spacer(Modifier.width(8.dp))
                Text("Scanning instructions for stack-built strings…", color = colors.textSecondary, fontSize = 12.sp)
            }
            return@Column
        }
        Text(
            "${found.size} stack string candidate(s). Bytes written to stack slots by mov/str sequences are grouped into printable runs.",
            color = colors.textSecondary,
            fontSize = 10.5.sp
        )
        Spacer(Modifier.height(6.dp))
        if (found.isEmpty()) {
            Text("No stack strings found.", color = colors.textSecondary, fontSize = 12.sp)
            return@Column
        }
        LazyColumn(
            modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
            verticalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            items(found) { item ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(colors.card)
                        .padding(horizontal = 9.dp, vertical = 7.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            "0x%08X".format(item.address),
                            color = colors.address,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Medium
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            item.text,
                            color = colors.textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.5.sp,
                            maxLines = 3,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    IconButton(
                        onClick = {
                            Clipboard.copy(context, item.text, "Stack string")
                            Toast.makeText(context, "Copied", Toast.LENGTH_SHORT).show()
                        },
                        modifier = Modifier.size(32.dp)
                    ) {
                        Icon(
                            Icons.Default.ContentCopy,
                            contentDescription = "Copy",
                            tint = colors.textSecondary,
                            modifier = Modifier.size(15.dp)
                        )
                    }
                }
            }
        }
    }
}

internal fun scanStackStrings(full: FullListing): List<StackString> {
    if (full.instructions.isEmpty()) return emptyList()
    val headers = full.headers.sortedBy { it.address }
    val insns = full.instructions.sortedBy { it.address }
    val out = ArrayList<StackString>()
    val seen = HashSet<String>()

    var regs = HashMap<String, Long>()
    var ptrs = HashMap<String, Pair<Long, Long>>() // reg -> (baseKey, sp-relative offset)
    var slots = TreeMap<Long, Int>() // encoded slot -> byte
    var slotAddr = HashMap<Long, Long>()

    fun encode(baseKey: Long, off: Long): Long = (baseKey shl 40) or (off and 0xFFFFFFFFFFL)

    fun flush() {
        if (slots.isEmpty()) {
            regs = HashMap()
            ptrs = HashMap()
            slots = TreeMap()
            slotAddr = HashMap()
            return
        }
        var prev: Long? = null
        val text = StringBuilder()
        var startAddr = 0L
        var startSlot = 0L
        fun emit() {
            if (text.length >= 4) {
                val s = text.toString()
                if (seen.add(s) && out.size < 300) out.add(StackString(startAddr, s))
            }
            text.setLength(0)
        }
        for ((slot, byte) in slots) {
            val printable = byte in 0x20..0x7E || byte == 0x09
            val contiguous = prev != null && (slot shr 40) == (prev shr 40) &&
                (slot and 0xFFFFFFFFFFL) == (prev and 0xFFFFFFFFFFL) + 1
            if (printable && (contiguous || text.isEmpty())) {
                if (text.isEmpty()) {
                    startAddr = slotAddr[slot] ?: 0L
                    startSlot = slot
                }
                text.append(byte.toChar())
            } else {
                emit()
            }
            prev = slot
        }
        emit()
        regs = HashMap()
        ptrs = HashMap()
        slots = TreeMap()
        slotAddr = HashMap()
    }

    var headerIdx = 0
    var started = false
    for (ins in insns) {
        while (headerIdx < headers.size && headers[headerIdx].address <= ins.address) {
            // A new function header closes the previous frame.
            if (started) {
                flush()
                started = false
            }
            headerIdx++
        }
        if (!started) started = true
        val m = ins.mnemonic.lowercase()
        val op = (ins.op_str).lowercase().replace(" ", "")
        if (op.isEmpty()) continue

        // ---- AArch64 / ARM register moves ----
        if (m == "mov" || m == "movz" || m == "movw" || m == "movs") {
            val parts = op.split(",")
            val dst = normReg(parts.getOrNull(0) ?: "")
            val src = parts.getOrNull(1) ?: ""
            if (dst.isNotEmpty()) {
                if (src.isNotEmpty() && (src.startsWith("#") || src.startsWith("0x") || src[0].isDigit())) {
                    val shift = parseShift(parts.getOrNull(2) ?: "")
                    val imm = parseImm(src)
                    if (imm != null) {
                        val mask = if (m == "movz" || m == "movw") 0xFFFFL else -1L
                        regs[dst] = ((imm and mask) shl shift) and 0xFFFFFFFFFFFFFFFFUL.toLong()
                        ptrs.remove(dst)
                    }
                } else {
                    val s = normReg(src)
                    if (regs.containsKey(s)) regs[dst] = regs[s]!! else regs.remove(dst)
                    if (ptrs.containsKey(s)) ptrs[dst] = ptrs[s]!! else ptrs.remove(dst)
                }
            }
        }
        if (m == "movk") {
            val parts = op.split(",")
            val dst = normReg(parts.getOrNull(0) ?: "")
            val imm = parseImm(parts.getOrNull(1) ?: "") ?: 0L
            val shift = parseShift(parts.getOrNull(2) ?: "")
            if (dst.isNotEmpty()) {
                val old = regs[dst] ?: 0L
                val mask = 0xFFFFL shl shift
                regs[dst] = (old and mask.inv()) or ((imm and 0xFFFFL) shl shift)
            }
        }
        if (m == "movt") {
            val parts = op.split(",")
            val dst = normReg(parts.getOrNull(0) ?: "")
            val imm = parseImm(parts.getOrNull(1) ?: "") ?: 0L
            val shift = parseShift(parts.getOrNull(2) ?: "").let { if (it == 0) 16 else it }
            if (dst.isNotEmpty()) {
                val old = regs[dst] ?: 0L
                val mask = 0xFFFFL shl shift
                regs[dst] = (old and mask.inv()) or ((imm and 0xFFFFL) shl shift)
            }
        }
        if (m == "mov" || m == "movs") {
            // mov x0, sp
            val parts = op.split(",")
            if (parts.size == 2) {
                val dst = normReg(parts[0])
                val src = parts[1]
                if (dst.isNotEmpty() && (src == "sp" || src == "r13")) {
                    ptrs[dst] = 0L to 0L
                    regs.remove(dst)
                }
            }
        }
        // ---- pointer arithmetic: add/sub xD, sp|ptr, #imm ----
        if (m == "add" || m == "sub" || m == "adds" || m == "subs") {
            val parts = op.split(",")
            val dst = normReg(parts.getOrNull(0) ?: "")
            val base = normReg(parts.getOrNull(1) ?: "")
            val imm = parseImm(parts.getOrNull(2) ?: "")
            if (dst.isNotEmpty() && imm != null) {
                val sign = if (m.startsWith("sub")) -1L else 1L
                val basePtr = when {
                    base == "sp" || base == "r13" -> 0L to 0L
                    base == "fp" || base == "x29" || base == "r11" -> 1L to 0L
                    else -> ptrs[base]
                }
                if (basePtr != null) {
                    ptrs[dst] = basePtr.first to (basePtr.second + sign * imm)
                    regs.remove(dst)
                }
            }
        }
        // ---- stack stores (AArch64/ARM): strb/strh/str/stur... src, [base, #off] ----
        if (m.startsWith("st") && !m.startsWith("stp") && !m.startsWith("stm")) {
            val width = when {
                m.contains("strb") || m.contains("sturb") -> 1
                m.contains("strh") || m.contains("sturh") -> 2
                m.startsWith("str") || m.startsWith("stur") -> {
                    val srcReg = normReg(op.substringBefore(","))
                    if (srcReg.startsWith("x")) 8 else 4
                }
                else -> 0
            }
            if (width > 0) {
                val bracket = op.indexOf('[')
                val close = op.indexOf(']')
                if (bracket > 0 && close > bracket) {
                    val srcReg = normReg(op.substring(0, bracket).trimEnd(','))
                    val addr = op.substring(bracket + 1, close)
                    val addrParts = addr.split(",")
                    val base = normReg(addrParts.getOrNull(0) ?: "")
                    val off = parseImm(addrParts.getOrNull(1) ?: "#0") ?: 0L
                    val baseKey: Long
                    val baseOff: Long
                    if (base == "sp" || base == "r13") {
                        baseKey = 0L; baseOff = 0L
                    } else if (base == "fp" || base == "x29" || base == "r11") {
                        baseKey = 1L; baseOff = 0L
                    } else if (ptrs.containsKey(base)) {
                        val p = ptrs[base]!!
                        baseKey = p.first
                        baseOff = p.second
                    } else {
                        baseKey = -1L; baseOff = 0L
                    }
                    if (baseKey >= 0) {
                        val value = regs[srcReg]
                        if (value != null) {
                            for (b in 0 until width) {
                                val slot = encode(baseKey, baseOff + off + b)
                                slots[slot] = ((value ushr (8 * b)) and 0xFFL).toInt()
                                slotAddr[slot] = ins.address
                            }
                        }
                    }
                }
            }
        }
        // ---- x86 direct immediate stores ----
        if (m == "mov" && op.contains("[")) {
            val width = when {
                op.contains("byteptr") -> 1
                op.contains("wordptr") && !op.contains("dword") && !op.contains("qword") -> 2
                op.contains("dwordptr") -> 4
                op.contains("qwordptr") -> 8
                else -> 0
            }
            if (width > 0) {
                val match = Regex("\\[(rsp|rbp|esp|ebp)([+-])(0x[0-9a-f]+|\\d+)]").find(op)
                val immMatch = Regex(",\\s*(-?0x[0-9a-f]+|-?\\d+)$").find(op)
                if (match != null && immMatch != null) {
                    val base = match.groupValues[1]
                    val sign = if (match.groupValues[2] == "-") -1L else 1L
                    val off = parseImm(match.groupValues[3]) ?: 0L
                    val imm = parseImm(immMatch.groupValues[1])
                    if (imm != null) {
                        val baseKey = if (base == "rsp" || base == "esp") 0L else 1L
                        for (b in 0 until width) {
                            val slot = encode(baseKey, sign * off + b)
                            slots[slot] = ((imm ushr (8 * b)) and 0xFFL).toInt()
                            slotAddr[slot] = ins.address
                        }
                    }
                }
            }
        }
    }
    flush()
    return out.sortedBy { it.address }
}

private fun normReg(raw: String): String =
    raw.trim().lowercase().removePrefix("#")

private fun parseShift(text: String): Int {
    val t = text.trim().lowercase().replace(" ", "")
    if (t.isEmpty()) return 0
    val m = Regex("lsl#?(\\d+)").find(t) ?: return 0
    return m.groupValues[1].toIntOrNull() ?: 0
}

private fun parseImm(raw: String): Long? {
    var t = raw.trim().lowercase().removePrefix("#")
    if (t.isEmpty()) return null
    var neg = false
    if (t.startsWith("-")) {
        neg = true
        t = t.substring(1)
    }
    if (t.startsWith("+")) t = t.substring(1)
    val value = when {
        t.startsWith("0x") -> t.substring(2).toLongOrNull(16)
        t.startsWith("0b") -> t.substring(2).toLongOrNull(2)
        else -> t.toLongOrNull(10)
    } ?: return null
    return if (neg) -value else value
}

// ---------------------------------------------------------------------------
// Pattern scan (anti-debug / OLLVM)
// ---------------------------------------------------------------------------

data class ObfFinding(
    val kind: String,
    val title: String,
    val detail: String,
    val address: Long,
    val patchable: Boolean,
    var patched: Boolean = false
)

private val ANTI_DEBUG_CALLS = listOf(
    "ptrace", "prctl", "syscall", "tgkill", "tkill", "kill", "raise", "abort",
    "sigaction", "signal", "waitpid", "fork", "vfork", "pthread_kill",
    "debugger", "frida", "xposed", "magisk", "isDebuggerConnected"
)

private val ANTI_DEBUG_STRINGS = listOf(
    "tracerpid", "/proc/self/status", "/proc/self/maps", "frida", "xposed",
    "magisk", "ro.debuggable", "ro.secure", "isdebuggerconnected", "jdwp", "gdb"
)

internal fun scanObfuscation(full: FullListing, syms: List<SymsDTO>): List<ObfFinding> {
    val out = ArrayList<ObfFinding>()
    val symByAddr = HashMap<Long, String>()
    for (s in syms) {
        if (s.value != 0L) {
            symByAddr[s.value] = s.demangled?.takeIf { it.isNotBlank() } ?: s.sym
        }
    }
    val insns = full.instructions.sortedBy { it.address }
    val window = ArrayDeque<Instruction>()

    for ((insIdx, ins) in insns.withIndex()) {
        val m = ins.mnemonic.lowercase()
        val op = (ins.display_op_str ?: ins.op_str)
        val opLower = op.lowercase()
        val targetName = ins.target?.let { symByAddr[it] }
        val resolved = (opLower + " " + (targetName ?: "").lowercase())

        // Anti-debug library calls
        if (m.startsWith("bl") || m == "call" || m == "callq") {
            val hit = ANTI_DEBUG_CALLS.firstOrNull { resolved.contains(it) }
            if (hit != null) {
                out.add(
                    ObfFinding(
                        kind = "Anti-debug call",
                        title = "Call to $hit",
                        detail = "0x%08X  %s %s".format(ins.address, ins.mnemonic, op),
                        address = ins.address,
                        patchable = true
                    )
                )
            }
        }

        // Debug trap instructions
        if (m == "brk" || m.startsWith("brk") || m == "bkpt" || m == "int3" || m == "ud2") {
            out.add(
                ObfFinding(
                    kind = "Debug trap",
                    title = "Trap instruction (${ins.mnemonic})",
                    detail = "0x%08X  %s %s".format(ins.address, ins.mnemonic, op),
                    address = ins.address,
                    patchable = true
                )
            )
        }

        // Direct syscalls: inspect the preceding window for the syscall number.
        if (m == "svc" || m == "swi" || m == "syscall" || m == "sysenter") {
            var number: Long? = null
            var numberReg = ""
            for (prev in window.reversed()) {
                val pm = prev.mnemonic.lowercase()
                val pop = prev.op_str.lowercase().replace(" ", "")
                if (pm == "mov" || pm == "movz" || pm == "movw") {
                    val parts = pop.split(",")
                    val dst = normReg(parts.getOrNull(0) ?: "")
                    if (dst == "x8" || dst == "rax" || dst == "eax" || dst == "r7" || dst == "x16") {
                        number = parseImm(parts.getOrNull(1) ?: "")
                        numberReg = dst
                        break
                    }
                }
            }
            if (number != null && number in setOf(26L, 101L, 117L, 129L, 130L, 131L, 134L, 135L, 200L, 224L)) {
                out.add(
                    ObfFinding(
                        kind = "Direct syscall",
                        title = "Anti-debug syscall #$number via $numberReg",
                        detail = "0x%08X  %s %s".format(ins.address, ins.mnemonic, op),
                        address = ins.address,
                        patchable = true
                    )
                )
            }
        }

        // Dead unconditional branch to the next instruction (OLLVM bogus flow)
        if ((m == "b" || m == "b.w" || m == "jmp") && ins.target != null) {
            val next = ins.address + (ins.bytes.size.takeIf { it > 0 } ?: 4)
            if (ins.target == next) {
                out.add(
                    ObfFinding(
                        kind = "OLLVM pattern",
                        title = "Dead branch to next instruction",
                        detail = "0x%08X  %s %s".format(ins.address, ins.mnemonic, op),
                        address = ins.address,
                        patchable = true
                    )
                )
            }
        }

        // Indirect branches: CFF dispatchers / jump tables
        val jmpOp = opLower.trim()
        val indirect = when {
            m == "br" && (opLower.startsWith("x") || opLower.startsWith("w")) -> true
            m == "bx" && !opLower.startsWith("lr") -> true
            m == "jmp" && Regex("^(r[a-z0-9]+|e[a-z]{2})$").matches(jmpOp) -> true
            else -> false
        }
        if (indirect) {
            out.add(
                ObfFinding(
                    kind = "OLLVM pattern",
                    title = "Indirect branch (possible CFF dispatcher)",
                    detail = "0x%08X  %s %s".format(ins.address, ins.mnemonic, op),
                    address = ins.address,
                    patchable = false
                )
            )
        }

        // Opaque predicate: cmp reg, same reg followed by conditional branch
        if (m == "cmp" || m == "cmn" || m == "tst") {
            val parts = opLower.replace(" ", "").split(",")
            if (parts.size == 2 && parts[0] == parts[1]) {
                val next = insns.getOrNull(insIdx + 1)
                if (next != null && next.mnemonic.lowercase().startsWith("b")) {
                    out.add(
                        ObfFinding(
                            kind = "OLLVM pattern",
                            title = "Opaque predicate (${ins.mnemonic} ${op} + ${next.mnemonic})",
                            detail = "0x%08X  %s %s".format(ins.address, ins.mnemonic, op),
                            address = next.address,
                            patchable = false
                        )
                    )
                }
            }
        }

        window.addLast(ins)
        if (window.size > 8) window.removeFirst()
    }

    // Anti-debug marker strings
    for (s in full.strings) {
        val lower = s.string.lowercase()
        val hit = ANTI_DEBUG_STRINGS.firstOrNull { lower.contains(it) }
        if (hit != null) {
            out.add(
                ObfFinding(
                    kind = "Anti-debug string",
                    title = "Marker \"$hit\"",
                    detail = "0x%08X  ${s.string.take(120)}".format(s.vaddr),
                    address = s.vaddr,
                    patchable = false
                )
            )
        }
    }

    return out.sortedWith(compareBy<ObfFinding> { it.kind }.thenBy { it.address }).take(400)
}

@Composable
private fun PatternScanTab(viewModel: ELFTraceViewModel, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    val fullListing by viewModel.fullListing.collectAsState()
    val elfInfo by viewModel.elfInfo.collectAsState()
    var findings by remember { mutableStateOf<List<ObfFinding>?>(null) }
    var confirmPatchAll by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(fullListing, elfInfo) {
        val listing = fullListing ?: return@LaunchedEffect
        findings = null
        findings = withContext(Dispatchers.Default) {
            scanObfuscation(listing, elfInfo?.syms.orEmpty())
        }
    }
    LaunchedEffect(Unit) {
        if (viewModel.fullListing.value == null) viewModel.loadFullListing()
    }

    fun patch(finding: ObfFinding) {
        if (finding.patched) return
        viewModel.applyQuickPatch(finding.address, 1) { result ->
            if (result.success) {
                finding.patched = true
                findings = findings?.map { if (it === finding) it.copy(patched = true) else it }
                Toast.makeText(context, "NOP patched at 0x%08X".format(finding.address), Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(context, result.error ?: "Patch failed", Toast.LENGTH_SHORT).show()
            }
        }
    }

    Column(Modifier.fillMaxWidth()) {
        val list = findings
        if (list == null) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = colors.primary)
                Spacer(Modifier.width(8.dp))
                Text("Scanning for anti-debug and OLLVM patterns…", color = colors.textSecondary, fontSize = 12.sp)
            }
            return@Column
        }
        val patchable = list.filter { it.patchable && !it.patched }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                "${list.size} finding(s) · ${patchable.size} patchable",
                color = colors.textSecondary,
                fontSize = 10.5.sp,
                modifier = Modifier.weight(1f)
            )
            if (patchable.isNotEmpty()) {
                Text(
                    "NOP ALL",
                    color = colors.primary,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .clickable { confirmPatchAll = true }
                        .padding(horizontal = 8.dp, vertical = 5.dp)
                )
            }
        }
        Spacer(Modifier.height(4.dp))
        if (list.isEmpty()) {
            Text("No anti-debug or OLLVM patterns found.", color = colors.textSecondary, fontSize = 12.sp)
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
                verticalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                items(list) { finding ->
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
                                fontSize = 9.5.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.weight(1f)
                            )
                            if (finding.patched) {
                                Text("PATCHED", color = colors.address, fontSize = 9.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                        Text(
                            finding.title,
                            color = colors.textPrimary,
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.Medium
                        )
                        Text(
                            finding.detail,
                            color = colors.textSecondary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                        Spacer(Modifier.height(4.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (finding.patchable && !finding.patched) {
                                SmallAction("Patch NOP", colors.primary) { patch(finding) }
                            }
                            if (finding.kind != "Anti-debug string") {
                                SmallAction("Disasm", colors.textSecondary) {
                                    viewModel.selectFunction(finding.address, "")
                                    viewModel.codeSubTab.value = 0
                                    viewModel.navigateTo(Screen.Code)
                                    onDismiss()
                                }
                            }
                            SmallAction("Copy", colors.textSecondary) {
                                Clipboard.copy(
                                    context,
                                    "0x%08X  %s  %s".format(finding.address, finding.title, finding.detail),
                                    "Deobf finding"
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (confirmPatchAll) {
        val patchable = findings.orEmpty().filter { it.patchable && !it.patched }
        AlertDialog(
            onDismissRequest = { confirmPatchAll = false },
            title = { Text("NOP all patchable findings?") },
            text = { Text("This patches ${patchable.size} instruction(s) to NOP. Every patch can be undone from Disasm / IDA View.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmPatchAll = false
                    patchable.forEach { patch(it) }
                }) { Text("Patch All") }
            },
            dismissButton = { TextButton(onClick = { confirmPatchAll = false }) { Text("Cancel") } }
        )
    }
}

@Composable
private fun SmallAction(label: String, tint: androidx.compose.ui.graphics.Color, onClick: () -> Unit) {
    Text(
        label,
        color = tint,
        fontSize = 10.sp,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(tint.copy(alpha = 0.12f))
            .clickable(onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 4.dp)
    )
}
