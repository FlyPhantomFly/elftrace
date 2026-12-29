package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.core.ExportFormat
import io.elftrace.app.core.ExportOptions
import io.elftrace.app.core.ExportScope
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.viewmodel.CodeExportState
import io.elftrace.app.viewmodel.CodeExporter
import io.elftrace.app.viewmodel.ExportPhase

/** The export sheet of the Code tab, in its window. */
@Composable
internal fun CodeExportDialog(state: CodeExportState, exporter: CodeExporter) {
    if (!state.visible) return
    Dialog(onDismissRequest = exporter::hide) {
        val colors = LocalELFTraceColors.current
        BoxWithConstraints {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = colors.surface,
                border = BorderStroke(1.dp, colors.border),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = dialogMaxHeight(maxHeight, fraction = 0.9f, max = 640.dp))
            ) {
                CodeExportSheet(
                    state = state,
                    onChoose = exporter::choose,
                    onStart = exporter::start,
                    onCancel = exporter::cancel,
                    onAgain = exporter::again,
                    onHide = exporter::hide
                )
            }
        }
    }
}

@Composable
internal fun CodeExportSheet(
    state: CodeExportState,
    onChoose: ((ExportOptions) -> ExportOptions) -> Unit,
    onStart: () -> Unit,
    onCancel: () -> Unit,
    onAgain: () -> Unit,
    onHide: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
        Text(tr("Export code"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
        Text(
            text = state.options.title,
            color = colors.textSecondary,
            fontSize = 11.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        Column(
            Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()).padding(top = 12.dp)
        ) {
            when (val phase = state.phase) {
                ExportPhase.Choose -> Choices(state, onChoose)
                is ExportPhase.Running -> RunningExport(phase)
                is ExportPhase.Done -> FinishedExport(phase)
                is ExportPhase.Failed -> Text(
                    phase.message,
                    color = colors.fault,
                    fontSize = 12.sp,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
                )
            }
        }
        DialogFooter {
            when (state.phase) {
                ExportPhase.Choose -> {
                    DialogCloseButton(onClick = onHide)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(
                        label = "Export",
                        onClick = onStart,
                        enabled = state.countError == null && state.count != 0
                    )
                }
                is ExportPhase.Running -> {
                    DialogSecondaryButton(label = "Cancel", onClick = onCancel)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(label = "Hide", onClick = onHide)
                }
                is ExportPhase.Done, is ExportPhase.Failed -> {
                    DialogSecondaryButton(label = "Export more", onClick = onAgain)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(label = "Close", onClick = onHide)
                }
            }
        }
    }
}

@Composable
private fun Choices(state: CodeExportState, onChoose: ((ExportOptions) -> ExportOptions) -> Unit) {
    val colors = LocalELFTraceColors.current
    val options = state.options
    Eyebrow("FUNCTIONS")
    Spacer(Modifier.height(4.dp))
    ScopeRow(state, ExportScope.Function, "This function", state.functionName, onChoose)
    if (options.bundle) {
        ScopeRow(state, ExportScope.Callees, "This function and its closures", "The functions it creates", onChoose)
    } else {
        ScopeRow(state, ExportScope.Callees, "This function and its calls", "What it reaches inside this library", onChoose)
    }
    if (options.scope == ExportScope.Callees) {
        FlowChips(Modifier.padding(start = 12.dp, bottom = 6.dp)) {
            for (depth in DEPTHS) {
                SelectableChip(
                    label = if (depth == 1 && !options.bundle) "1 call deep" else "$depth deep",
                    selected = options.depth == depth,
                    onClick = { onChoose { it.copy(depth = depth) } }
                )
            }
        }
    }
    if (options.bundle) {
        ScopeRow(state, ExportScope.All, "All functions", "The whole bundle", onChoose)
    } else {
        ScopeRow(state, ExportScope.Named, "All named functions", "Everything with a symbol", onChoose)
        ScopeRow(
            state, ExportScope.All, "All functions",
            "Also unnamed ones found in the code; for stripped files", onChoose
        )
    }
    state.countError?.let {
        Text(it, color = colors.fault, fontSize = 11.5.sp, modifier = Modifier.padding(vertical = 4.dp))
    }

    Spacer(Modifier.height(10.dp))
    Eyebrow("FILE")
    FlowChips {
        SelectableChip(if (options.bundle) "JavaScript" else "C listing", options.format == ExportFormat.C, {
            onChoose { it.copy(format = ExportFormat.C) }
        })
        SelectableChip(
            "JSON project", options.format == ExportFormat.Json,
            { onChoose { it.copy(format = ExportFormat.Json) } }
        )
    }
    Note(
        if (options.format == ExportFormat.C) {
            "One text file to read or search."
        } else if (options.bundle) {
            "Number, name, place, closures and code of each function, for other tools."
        } else {
            "Name, address, size, calls and code of each function, for other tools."
        }
    )

    if (options.bundle) {
        // A map leads into the listing; there is none for the JSON project.
        if (options.format != ExportFormat.C) return
        Spacer(Modifier.height(10.dp))
        Eyebrow("CRASH REPORTS")
        FlowChips {
            SelectableChip("Source map", options.sourceMap, { onChoose { it.copy(sourceMap = !it.sourceMap) } })
        }
        Note(
            "Adds a .js.map file. Tools such as metro-symbolicate use it to turn a place like " +
                "index.android.bundle:1:48213 into a line of this export."
        )
        return
    }

    Spacer(Modifier.height(10.dp))
    Eyebrow("DECOMPILER")
    FlowChips {
        SelectableChip("Ghidra", !options.quick, { onChoose { it.copy(quick = false) } })
        SelectableChip("Quick", options.quick, { onChoose { it.copy(quick = true) } })
    }
    Note(
        if (options.quick) {
            "The built-in decompiler: fast, rougher code."
        } else {
            "The code the Code tab shows. A large library can take an hour."
        }
    )
}

@Composable
private fun ScopeRow(
    state: CodeExportState,
    scope: ExportScope,
    title: String,
    detail: String,
    onChoose: ((ExportOptions) -> ExportOptions) -> Unit
) {
    val colors = LocalELFTraceColors.current
    val chosen = state.options.scope == scope
    FlatRow(
        modifier = Modifier.semantics { selected = chosen },
        onClick = { onChoose { it.copy(scope = scope) } },
        selected = chosen
    ) {
        Column(Modifier.weight(1f)) {
            Text(tr(title), color = colors.textPrimary, fontSize = 13.sp)
            Text(
                // A single function's detail is its name.
                if (scope == ExportScope.Function) detail else tr(detail),
                color = colors.textSecondary,
                fontSize = 11.sp,
                fontFamily = if (scope == ExportScope.Function) LocalCodeFontFamily.current else null,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        if (chosen && state.countError == null) {
            Spacer(Modifier.width(8.dp))
            val count = state.count
            if (count == null) {
                CircularProgressIndicator(
                    Modifier.size(14.dp).semantics { contentDescription = "Counting functions" },
                    color = colors.primary, strokeWidth = 2.dp
                )
            } else {
                Text("%,d".format(count), color = colors.primary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
private fun RunningExport(phase: ExportPhase.Running) {
    val colors = LocalELFTraceColors.current
    val progress = phase.progress
    if (progress.total > 0) {
        LinearProgressIndicator(
            progress = { progress.done.toFloat() / progress.total },
            modifier = Modifier.fillMaxWidth(),
            color = colors.primary,
            trackColor = colors.border
        )
    } else {
        LinearProgressIndicator(Modifier.fillMaxWidth(), color = colors.primary, trackColor = colors.border)
    }
    Spacer(Modifier.height(10.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(
            text = if (progress.total > 0) {
                "%,d of %,d".format(progress.done, progress.total)
            } else {
                "Loading the file"
            },
            color = colors.textPrimary,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.weight(1f)
        )
        Text(elapsed(phase.seconds), color = colors.textSecondary, fontSize = 12.sp, fontFamily = LocalCodeFontFamily.current)
    }
    if (progress.function.isNotEmpty()) {
        Text(
            progress.function,
            color = colors.textSecondary,
            fontSize = 11.sp,
            fontFamily = LocalCodeFontFamily.current,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
    Spacer(Modifier.height(10.dp))
    Note("You can hide this and go on working. Android may stop the export if ELFTrace is closed.")
}

@Composable
private fun FinishedExport(phase: ExportPhase.Done) {
    val colors = LocalELFTraceColors.current
    val summary = phase.summary
    Column(Modifier.semantics { liveRegion = LiveRegionMode.Polite }) {
        Text(tr("Saved"), color = colors.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        Text(phase.path, color = colors.address, fontSize = 12.sp, fontFamily = LocalCodeFontFamily.current)
        Spacer(Modifier.height(8.dp))
        Text(exportResultLine(summary.decompiled, summary.bytes), color = colors.textPrimary, fontSize = 12.sp)
    }
    if (summary.stopped != null) Note("The file reached its size limit, so later functions are missing.")
    if (summary.failed > 0) {
        Spacer(Modifier.height(10.dp))
        Eyebrow(tr("NOT DECOMPILED (%s)", "%,d".format(summary.failed)))
        for (error in summary.errors) {
            Column(Modifier.padding(vertical = 4.dp)) {
                Text(
                    "${error.name} ${error.address}",
                    color = colors.textPrimary, fontSize = 11.sp, fontFamily = LocalCodeFontFamily.current,
                    maxLines = 1, overflow = TextOverflow.Ellipsis
                )
                Text(error.error, color = colors.textSecondary, fontSize = 11.sp)
            }
        }
        val rest = summary.failed - summary.errors.size
        if (rest > 0) Note("%,d more; each is noted in the file.".format(rest))
    }
}

@Composable
private fun Note(text: String) {
    Text(text, color = LocalELFTraceColors.current.textSecondary, fontSize = 11.sp, lineHeight = 15.sp)
}

/** Chips that wrap: at 200% text two of them already fill a phone's width. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FlowChips(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    FlowRow(modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) { content() }
}

private val DEPTHS = listOf(1, 2, 3, 5)

internal fun exportResultLine(functions: Int, bytes: Long): String {
    val size = when {
        bytes >= 1024 * 1024 -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
        bytes >= 1024 -> "%.0f KB".format(bytes / 1024.0)
        else -> "$bytes B"
    }
    return "${plural(functions, "function")}, $size"
}

internal fun elapsed(seconds: Int): String = "%d:%02d".format(seconds / 60, seconds % 60)
