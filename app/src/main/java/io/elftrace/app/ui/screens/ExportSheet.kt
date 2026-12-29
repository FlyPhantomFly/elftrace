package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.ui.theme.DialogCloseButton
import io.elftrace.app.ui.theme.DialogFooter
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.ui.theme.heading
import io.elftrace.app.ui.theme.tr

/** What can be written to the Download folder from an open library. */
internal enum class Export(val title: String, val about: String) {
    Library("The library", "With your patches, ready to put back"),
    Code("Code", "One function, or every function, as C or assembly"),
    ReportMarkdown("Report (Markdown)", "Your notes, patches and findings as text"),
    ReportHtml("Report (HTML)", "The same report for a browser"),
    Signatures("Signatures", "Names this library's functions in another file")
}

@Composable
internal fun ExportDialog(onExport: (Export) -> Unit, onDismiss: () -> Unit) {
    Dialog(onDismissRequest = onDismiss) { ExportSheet(onExport, onDismiss) }
}

@Composable
internal fun ExportSheet(onExport: (Export) -> Unit, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.surface,
        border = BorderStroke(1.dp, colors.border),
        modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
    ) {
        Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
            Text(
                tr("Export"),
                color = colors.primary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.heading()
            )
            Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
                Export.entries.forEach { kind ->
                    FlatRow(onClick = {
                        onDismiss()
                        onExport(kind)
                    }) {
                        Column {
                            Text(tr(kind.title), color = colors.textPrimary, fontSize = 13.5.sp)
                            Text(kind.about, color = colors.textSecondary, fontSize = 12.sp, lineHeight = 16.sp)
                        }
                    }
                }
            }
            DialogFooter { DialogCloseButton(onClick = onDismiss) }
        }
    }
}
