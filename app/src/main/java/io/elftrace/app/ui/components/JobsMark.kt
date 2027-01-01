package io.elftrace.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.ui.theme.DialogCloseButton
import io.elftrace.app.ui.theme.DialogFooter
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.ui.theme.heading
import io.elftrace.app.ui.theme.rowHeight
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.RunningJob
import kotlinx.coroutines.delay

/** A thin line over the navigation while something runs. A tap lists what it is. */
@Composable
internal fun JobsMark(jobs: List<RunningJob>, modifier: Modifier = Modifier) {
    val colors = LocalELFTraceColors.current
    var listed by remember { mutableStateOf(false) }
    // Work that is over in a moment would only make the frame jump.
    var worth by remember { mutableStateOf(false) }
    LaunchedEffect(jobs.isEmpty()) {
        worth = false
        if (jobs.isNotEmpty()) {
            delay(SHOW_AFTER_MS)
            worth = true
        }
    }
    val first = jobs.firstOrNull()
    if (worth && first != null) {
        Row(
            modifier
                .fillMaxWidth()
                .clickable(role = Role.Button, onClickLabel = tr("Show running jobs")) { listed = true }
                .heightIn(min = rowHeight(tall = 48.dp, compact = 36.dp))
                .padding(horizontal = 14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            CircularProgressIndicator(Modifier.size(13.dp), color = colors.alive, strokeWidth = 2.dp)
            Spacer(Modifier.width(10.dp))
            Text(
                if (jobs.size == 1) tr(first.title) else tr("%s jobs running", jobs.size),
                color = colors.textPrimary,
                fontSize = 12.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            if (jobs.size == 1 && first.progress != null) {
                Text("${(first.progress * 100).toInt()}%", color = colors.textSecondary, fontSize = 12.sp)
            }
        }
    }
    if (listed) {
        Dialog(onDismissRequest = { listed = false }) { JobsSheet(jobs) { listed = false } }
    }
}

private const val SHOW_AFTER_MS = 700L

@Composable
internal fun JobsSheet(jobs: List<RunningJob>, onClose: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.surface,
        border = BorderStroke(1.dp, colors.border),
        modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
    ) {
        Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
            Text(
                tr("Running"),
                color = colors.primary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.heading()
            )
            Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
                if (jobs.isEmpty()) {
                    Text(
                        tr("Nothing is running."),
                        color = colors.textSecondary,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )
                }
                jobs.forEach { job -> JobRow(job, onClose) }
            }
            DialogFooter { DialogCloseButton(onClick = onClose) }
        }
    }
}

@Composable
private fun JobRow(job: RunningJob, onClose: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
        Text(tr(job.title), color = colors.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        if (job.detail.isNotEmpty()) {
            Text(
                job.detail,
                color = colors.textSecondary,
                fontSize = 11.5.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        val line = Modifier.fillMaxWidth().padding(top = 8.dp)
        if (job.progress != null) {
            LinearProgressIndicator({ job.progress }, line, color = colors.alive, trackColor = colors.border)
        } else {
            LinearProgressIndicator(line, color = colors.alive, trackColor = colors.border)
        }
        Row {
            DialogTextButton("Show", onClick = {
                onClose()
                job.open()
            })
            job.cancel?.let { DialogTextButton("Cancel", onClick = it) }
        }
    }
}
