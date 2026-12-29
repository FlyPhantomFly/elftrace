package io.elftrace.app.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.ui.theme.DialogPrimaryButton
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.Eyebrow
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.heading
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.SavedRun
import io.elftrace.app.viewmodel.compareRuns
import java.text.DateFormat
import java.util.Date

/** What the list of earlier runs can do. */
internal class RunActions(
    /** Put a run's inputs in the form. */
    val load: (SavedRun) -> Unit,
    /** Run it again with its inputs, at once. */
    val again: (SavedRun) -> Unit,
    /** Choose it for a comparison, or not. */
    val pick: (SavedRun) -> Unit,
    val compare: () -> Unit,
    val remove: ((SavedRun) -> Unit)? = null
)

/** The function's kept runs, the newest first; two picked ones can be compared. */
@Composable
internal fun EarlierRuns(runs: List<SavedRun>, picked: List<Long>, actions: RunActions) {
    val colors = LocalELFTraceColors.current
    Row(Modifier.fillMaxWidth().padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
        Eyebrow(tr("EARLIER RUNS  %s", runs.size))
        Spacer(Modifier.weight(1f))
        if (picked.size == 2) {
            DialogTextButton("Compare", onClick = actions.compare, bold = true, tint = colors.primary)
        } else if (runs.size >= 2) {
            Text(tr("Tap two to compare"), color = colors.textSecondary, fontSize = SmallText)
        }
    }
    runs.forEach { run ->
        val selected = run.id in picked
        FlatRow(
            onClick = { actions.pick(run) },
            onClickLabel = if (selected) "Leave out of the comparison" else "Choose for a comparison",
            onLongClick = { actions.load(run) },
            onLongClickLabel = "Put its inputs in the form",
            selected = selected,
            dense = true
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    run.inputs,
                    color = colors.textPrimary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    "${time(run.created)}  ·  ${run.outcome}",
                    color = if (run.report.fault != null || run.report.error != null) colors.fault else colors.textSecondary,
                    fontSize = SmallText,
                    maxLines = 1
                )
            }
            DialogTextButton("Run", onClick = { actions.again(run) })
            actions.remove?.let { remove -> DialogTextButton("Forget", onClick = { remove(run) }) }
        }
    }
}

/** Two runs side by side, the older on the left; the lines that differ stand out. */
@Composable
internal fun RunComparison(older: SavedRun, newer: SavedRun, onBack: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val lines = compareRuns(older, newer)
    val differ = lines.count { !it.same }
    Column(Modifier.fillMaxWidth()) {
        Text(tr("Compare Runs"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
        Spacer(Modifier.height(4.dp))
        Text(
            when (differ) {
                0 -> "The two runs are the same."
                1 -> "1 line differs."
                else -> "$differ lines differ."
            },
            color = colors.textSecondary,
            fontSize = 11.sp
        )
        Row(Modifier.fillMaxWidth().padding(top = 8.dp)) {
            Spacer(Modifier.width(LABEL_WIDTH))
            Eyebrow(time(older.created), Modifier.weight(1f))
            Eyebrow(time(newer.created), Modifier.weight(1f))
        }
        var section = ""
        lines.forEach { line ->
            if (line.section != section) {
                section = line.section
                Eyebrow(section.uppercase(), Modifier.padding(top = 10.dp, bottom = 2.dp), color = colors.primary)
            }
            Row(
                Modifier
                    .fillMaxWidth()
                    .background(
                        if (line.same) colors.bg.copy(alpha = 0f) else colors.annotationBg,
                        RoundedCornerShape(4.dp)
                    )
                    .padding(vertical = 3.dp, horizontal = 2.dp)
            ) {
                Text(line.label, color = colors.textSecondary, fontSize = SmallText, modifier = Modifier.width(LABEL_WIDTH))
                listOf(line.left, line.right).forEach { value ->
                    Text(
                        value.ifEmpty { "—" },
                        color = if (line.same) colors.textSecondary else colors.textPrimary,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = SmallText,
                        maxLines = 4,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f).padding(end = 4.dp)
                    )
                }
            }
        }
        Row(Modifier.fillMaxWidth().padding(top = 12.dp)) {
            Spacer(Modifier.weight(1f))
            DialogPrimaryButton("Back", onClick = onBack)
        }
    }
}

private val LABEL_WIDTH = 78.dp

private fun time(millis: Long): String =
    DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(millis))
