package io.elftrace.app.ui.screens

import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.EmuArch
import io.elftrace.app.core.models.SymsDTO
import io.elftrace.app.core.models.addressHex
import io.elftrace.app.core.models.hexQueryOf
import io.elftrace.app.ui.components.EmulationPanel
import io.elftrace.app.ui.theme.Eyebrow
import io.elftrace.app.ui.theme.FilterField
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.rememberMomentumFlingBehavior
import io.elftrace.app.ui.theme.scaledHeight
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.ELFTraceViewModel

/**
 * Analysis tab's Emulate pane: pick a function (or recover them in a stripped
 * binary), then run it through the emulator on the shared [EmulationPanel].
 * The form stays in the disassembly sheet too (`Run Function`) for the
 * function you are already looking at.
 */
@Composable
fun EmulateScreen(viewModel: ELFTraceViewModel) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val info by viewModel.elfInfo.collectAsState()
    val origin by viewModel.origin.collectAsState()
    // Keyed on the open binary, like the Strings queries: a filter typed for one
    // file must not follow you into the next one.
    val fileName by viewModel.currentFileName.collectAsState()
    val field = rememberSaveable(fileName, saver = TextFieldState.Saver) { TextFieldState() }
    val filter = field.text.toString()
    var selected by remember { mutableStateOf<SymsDTO?>(null) }
    var recovering by remember { mutableStateOf(false) }
    val crash by viewModel.crashReader.state.collectAsState()
    val runs by viewModel.emulationRuns.runs.collectAsState()
    val crashFile = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        uri?.let(viewModel::readCrashFile)
    }
    CrashReportDialog(
        crash,
        CrashActions(
            edit = viewModel.crashReader::edit,
            read = { viewModel.crashReader.read() },
            openFile = { crashFile.launch("*/*") },
            again = viewModel.crashReader::again,
            code = { viewModel.openCrashPlace(it.address, it.function) },
            path = viewModel.crashReader::path,
            closePath = viewModel.crashReader::closePath,
            open = { viewModel.openCrashPlace(it, null) },
            hide = viewModel.crashReader::hide
        )
    )

    val functions = remember(info, filter) {
        val image = info ?: return@remember emptyList()
        val all = image.syms
            .filter { it.value != 0L && image.isExecutable(it.value) }
            .distinctBy { it.value }
            .sortedBy { it.value }
        if (filter.isBlank()) {
            all
        } else {
            val q = hexQueryOf(filter)
            val needle = filter.trim()
            all.filter {
                it.displayName.contains(needle, ignoreCase = true) ||
                    (q != null && addressHex(it.value).contains(q, ignoreCase = true))
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.bg)
            .padding(horizontal = 12.dp, vertical = 6.dp)
    ) {
        // One list of functions: shown above the panel in portrait and beside
        // it in landscape, where it would otherwise cost the panel its height.
        val picker: @Composable () -> Unit = {
            Column(modifier = Modifier.fillMaxHeight()) {
                FilterField(field, "Filter function or address")

                Spacer(Modifier.height(8.dp))

                // The buttons move to a second row when the three do not fit in one.
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    itemVerticalAlignment = Alignment.CenterVertically
                ) {
                    Box(Modifier.weight(1f)) {
                        Eyebrow(tr("%s FUNCTIONS", functions.size))
                    }
                    OutlinedButton(
                        onClick = viewModel.crashReader::show,
                        enabled = info != null,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.height(scaledHeight(30.dp))
                    ) {
                        Text(tr("Crash Report"), fontSize = 10.5.sp, fontWeight = FontWeight.SemiBold)
                    }
                    OutlinedButton(
                        onClick = {
                            recovering = true
                            viewModel.recoverFunctions { res ->
                                recovering = false
                                val msg = when {
                                    res.error != null -> res.error
                                    res.added == 0 -> "No new functions"
                                    else ->
                                        "Recovered ${res.added} new " +
                                            (if (res.added == 1) "function" else "functions")
                                }
                                Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                            }
                        },
                        enabled = info != null && !recovering,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.height(scaledHeight(30.dp))
                    ) {
                        Text(tr("Recover Functions"), fontSize = 10.5.sp, fontWeight = FontWeight.SemiBold)
                    }
                }

                Spacer(Modifier.height(6.dp))

                when {
                    info == null -> Text(
                        "Open a binary to emulate its functions.",
                        color = colors.textSecondary,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(top = 12.dp)
                    )
                    functions.isEmpty() -> Text(
                        "No functions matched. Recover Functions finds starts in a stripped binary.",
                        color = colors.textSecondary,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(top = 12.dp)
                    )
                    else -> LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        flingBehavior = rememberMomentumFlingBehavior(),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        items(
                            items = functions,
                            key = { it.value },
                            contentType = { "function" }
                        ) { fn ->
                            val isSelected = selected?.value == fn.value
                            FlatRow(
                                selected = isSelected,
                                onClick = { selected = fn },
                                onClickLabel = "Select ${fn.displayName}"
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = fn.displayName,
                                        color = if (isSelected) colors.primary else colors.textPrimary,
                                        fontFamily = LocalCodeFontFamily.current,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.Medium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Spacer(Modifier.height(1.dp))
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Text(
                                            text = "0x${"%08X".format(fn.value)}",
                                            color = colors.address,
                                            fontFamily = LocalCodeFontFamily.current,
                                            fontSize = 10.sp
                                        )
                                        if (fn.size > 0) {
                                            Spacer(Modifier.width(8.dp))
                                            Text(
                                                text = plural(fn.size, "byte"),
                                                color = colors.textSecondary,
                                                fontFamily = LocalCodeFontFamily.current,
                                                fontSize = 10.sp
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

        val detail: @Composable () -> Unit = {
            val target = selected
            if (target != null) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    IconButton(onClick = { selected = null }, modifier = Modifier.size(32.dp)) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back to functions",
                            tint = colors.primary,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                    Spacer(Modifier.width(6.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = target.displayName,
                            color = colors.textPrimary,
                            fontFamily = LocalCodeFontFamily.current,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = "0x${"%08X".format(target.value)}",
                            color = colors.textSecondary,
                            fontFamily = LocalCodeFontFamily.current,
                            fontSize = 10.sp,
                            maxLines = 1
                        )
                    }
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                        .verticalScroll(rememberScrollState())
                ) {
                    EmulationPanel(
                        address = target.value,
                        name = target.displayName,
                        arch = info?.emuArch ?: EmuArch.UNKNOWN,
                        constructorName = info?.constructorFor(target.value)?.displayName,
                        emulate = viewModel::emulateFunction,
                        runs = runs.filter { it.function == target.value },
                        onRunDone = { form, withObject, report -> viewModel.keepRun(target.value, form, withObject, report) },
                        onForgetRun = viewModel::removeRun,
                        app = origin?.app,
                        pathToOffset = viewModel::pathToOffset,
                        onCancel = { viewModel.cancelEmulation() },
                        showContext = false,
                        onOpenTrace = { addr, sym ->
                            viewModel.selectFunction(addr, sym ?: "0x${addr.toString(16)}")
                            viewModel.codeSubTab.value = 0
                            viewModel.showCode()
                        }
                    )
                }
            }
        }

        if (selected == null) picker() else detail()
    }
}
