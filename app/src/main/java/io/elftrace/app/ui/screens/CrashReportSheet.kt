package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.core.models.CrashFrame
import io.elftrace.app.core.models.CrashReport
import io.elftrace.app.core.models.PathToOffsetReport
import io.elftrace.app.ui.theme.DialogFooter
import io.elftrace.app.ui.theme.DialogPrimaryButton
import io.elftrace.app.ui.theme.DialogSecondaryButton
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.Eyebrow
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.ui.theme.heading
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.CrashReaderState

internal class CrashActions(
    val edit: (String) -> Unit,
    val read: () -> Unit,
    val openFile: () -> Unit,
    val again: () -> Unit,
    val code: (CrashFrame) -> Unit,
    val path: (CrashFrame) -> Unit,
    val closePath: () -> Unit,
    /** A branch of a path, to see it in the code. */
    val open: (Long) -> Unit,
    val hide: () -> Unit
)

@Composable
internal fun CrashReportDialog(state: CrashReaderState, actions: CrashActions) {
    if (!state.visible) return
    Dialog(onDismissRequest = actions.hide) {
        val colors = LocalELFTraceColors.current
        BoxWithConstraints {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = colors.surface,
                border = BorderStroke(1.dp, colors.border),
                modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight(maxHeight, fraction = 0.9f, max = 720.dp))
            ) {
                CrashReportSheet(state, actions)
            }
        }
    }
}

@Composable
internal fun CrashReportSheet(state: CrashReaderState, actions: CrashActions) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
        Text(tr("Crash report"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
        Spacer(Modifier.height(6.dp))
        val report = state.report
        val pathFrame = state.pathFrame
        when {
            state.reading -> {
                Paragraph("Reading the report…")
                LinearProgressIndicator(Modifier.fillMaxWidth().padding(vertical = 8.dp), color = colors.primary, trackColor = colors.border)
            }
            report == null -> Ask(state, actions)
            report.error != null -> {
                Paragraph(report.error)
                DialogFooter {
                    DialogSecondaryButton("Close", onClick = actions.hide)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton("Change", onClick = actions.again)
                }
            }
            pathFrame != null -> Path(pathFrame, state.path, actions)
            else -> Frames(report, actions)
        }
    }
}

@Composable
private fun ColumnScope.Ask(state: CrashReaderState, actions: CrashActions) {
    val colors = LocalELFTraceColors.current
    Paragraph(
        "Paste a tombstone or the stack trace from logcat, the lines that start with #00 pc. " +
            "ELFTrace finds the frames that are in this library and names their functions."
    )
    Spacer(Modifier.height(8.dp))
    OutlinedTextField(
        value = state.text,
        onValueChange = actions.edit,
        placeholder = { Text("#00 pc 000000000006bc98  /data/app/…/libfoo.so", fontFamily = LocalCodeFontFamily.current, fontSize = 11.sp) },
        minLines = 5,
        maxLines = 10,
        textStyle = TextStyle(fontFamily = LocalCodeFontFamily.current, fontSize = 11.sp, color = colors.textPrimary),
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
        modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = colors.primary,
            unfocusedBorderColor = colors.border
        )
    )
    DialogFooter {
        DialogTextButton("Open File", onClick = actions.openFile)
        Spacer(Modifier.weight(1f))
        DialogSecondaryButton("Cancel", onClick = actions.hide)
        Spacer(Modifier.width(8.dp))
        DialogPrimaryButton("Read", onClick = actions.read, enabled = state.text.isNotBlank())
    }
}

@Composable
private fun ColumnScope.Frames(report: CrashReport, actions: CrashActions) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
        Paragraph(
            when (report.matched) {
                0 -> "None of the ${report.frames} frames is in ${report.library.name}."
                1 -> "1 of ${report.frames} frames is in ${report.library.name}."
                else -> "${report.matched} of ${report.frames} frames are in ${report.library.name}."
            }
        )
        if (report.different_build) {
            Text(
                "Some frames name ${report.library.name} but another build of it: their offsets point at " +
                    "other code, so they are not matched. Open the library from the same app version.",
                color = colors.annotation,
                fontSize = 12.sp,
                lineHeight = 17.sp,
                modifier = Modifier.padding(vertical = 4.dp)
            )
        }
        listOfNotNull(report.process, report.signal, report.abort?.let { "Abort: $it" }).forEach {
            Text(it, color = colors.textSecondary, fontFamily = LocalCodeFontFamily.current, fontSize = 11.sp, maxLines = 3, overflow = TextOverflow.Ellipsis)
        }
        report.stacks.forEachIndexed { number, stack ->
            // Other threads only when they pass through this library.
            if (number > 0 && stack.frames.none { it.inLibrary }) return@forEachIndexed
            Eyebrow(
                if (number == 0) "CRASHED THREAD" else "THREAD ${number + 1}",
                Modifier.padding(top = 12.dp, bottom = 2.dp)
            )
            stack.frames.forEach { frame -> FrameRow(frame, actions) }
        }
    }
    DialogFooter {
        DialogTextButton("Change", onClick = actions.again)
        Spacer(Modifier.weight(1f))
        DialogPrimaryButton("Close", onClick = actions.hide)
    }
}

@Composable
private fun FrameRow(frame: CrashFrame, actions: CrashActions) {
    val colors = LocalELFTraceColors.current
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(
            "#%02d".format(frame.index),
            color = colors.textSecondary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.sp,
            modifier = Modifier.width(34.dp)
        )
        Column(Modifier.weight(1f)) {
            if (frame.inLibrary) {
                Text(
                    frame.function?.let { "$it + 0x${(frame.offset ?: 0).toString(16)}" } ?: frame.pc,
                    color = colors.primary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(frame.pc, color = colors.address, fontFamily = LocalCodeFontFamily.current, fontSize = SmallText)
            } else {
                Text(
                    frame.symbol ?: frame.pc,
                    color = colors.textSecondary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(frame.libraryName, color = colors.textSecondary.copy(alpha = 0.7f), fontSize = SmallText, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        if (frame.inLibrary) {
            DialogTextButton("Code", onClick = { actions.code(frame) })
            DialogTextButton("Path", onClick = { actions.path(frame) })
        }
    }
}

@Composable
private fun ColumnScope.Path(frame: CrashFrame, path: PathToOffsetReport?, actions: CrashActions) {
    val colors = LocalELFTraceColors.current
    Text(
        "PATH  ${frame.function ?: "function"} + 0x${(frame.offset ?: 0).toString(16)}",
        color = colors.textSecondary,
        fontFamily = LocalCodeFontFamily.current,
        fontSize = 11.sp
    )
    Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
        when {
            path == null -> LinearProgressIndicator(Modifier.fillMaxWidth().padding(vertical = 8.dp), color = colors.primary, trackColor = colors.border)
            path.error != null -> Paragraph(path.error)
            path.decision_points.isEmpty() -> Paragraph("No branch decisions before this place: every run of the function reaches it.")
            else -> {
                Paragraph("The branches taken from the start of the function to the crash. Tap one to see it.")
                path.decision_points.forEach { point ->
                    FlatRow(onClick = { actions.open(point.address) }, dense = true) {
                        Text(
                            point.edge,
                            color = colors.annotation,
                            fontFamily = LocalCodeFontFamily.current,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.width(56.dp)
                        )
                        Column(Modifier.weight(1f)) {
                            Text("%X".format(point.address), color = colors.address, fontFamily = LocalCodeFontFamily.current, fontSize = SmallText)
                            Text(point.instruction, color = colors.textPrimary, fontFamily = LocalCodeFontFamily.current, fontSize = 11.sp)
                        }
                    }
                }
            }
        }
    }
    DialogFooter {
        DialogTextButton("Code", onClick = { actions.code(frame) })
        Spacer(Modifier.weight(1f))
        DialogPrimaryButton("Back", onClick = actions.closePath)
    }
}

@Composable
private fun Paragraph(text: String) = Text(
    text,
    color = LocalELFTraceColors.current.textSecondary,
    fontSize = 12.sp,
    lineHeight = 17.sp,
    modifier = Modifier.background(LocalELFTraceColors.current.surface).padding(vertical = 4.dp)
)
