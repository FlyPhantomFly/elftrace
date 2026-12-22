package io.elftrace.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.core.models.BuildDiffReport
import io.elftrace.app.core.models.DiffDetailRow
import io.elftrace.app.core.models.DiffFunction
import io.elftrace.app.core.models.DiffFunctionRef
import io.elftrace.app.core.models.DiffStringTable
import io.elftrace.app.ui.theme.*

/**
 * The build-diff sheet: summary counts and the changed/added/removed functions
 * first. Tapping a row replaces the list with its side-by-side listing.
 * It is split from its window so the JVM tests can render it directly.
 */
@Composable
internal fun BuildDiffDialog(
    report: BuildDiffReport?,
    loading: Boolean,
    error: String?,
    pickedPath: String?,
    onPickOther: () -> Unit,
    onRun: () -> Unit,
    onDismiss: () -> Unit,
    /** What the open file is called in the texts. */
    fileKind: String = ".so"
) {
    Dialog(onDismissRequest = onDismiss) {
        val colors = LocalELFTraceColors.current
        BoxWithConstraints {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = colors.surface,
                border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = dialogMaxHeight(maxHeight))
            ) {
                BuildDiffSheet(
                    report = report,
                    loading = loading,
                    error = error,
                    pickedPath = pickedPath,
                    onPickOther = onPickOther,
                    onRun = onRun,
                    onDismiss = onDismiss,
                    fileKind = fileKind
                )
            }
        }
    }
}

@Composable
internal fun BuildDiffSheet(
    report: BuildDiffReport?,
    loading: Boolean,
    error: String?,
    pickedPath: String?,
    onPickOther: () -> Unit,
    onRun: () -> Unit,
    onDismiss: () -> Unit,
    /** What the open file is called in the texts. */
    fileKind: String = ".so"
) {
    val colors = LocalELFTraceColors.current
    var query by remember { mutableStateOf("") }
    var statusFilter by remember { mutableStateOf("all") }
    var selected by remember { mutableStateOf<DiffFunction?>(null) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (selected != null) {
                IconButton(onClick = { selected = null }, modifier = Modifier.size(28.dp)) {
                    Icon(
                        Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back to the function list",
                        tint = colors.primary,
                        modifier = Modifier.size(18.dp)
                    )
                }
                Spacer(Modifier.width(4.dp))
            }
            Text(
                text = if (selected != null) selected?.name.orEmpty() else "Build Diff",
                color = colors.primary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
        }
        Spacer(Modifier.height(2.dp))
        Text(
            text = when {
                report != null -> summaryLine(report)
                loading -> "Working"
                error != null -> "Build diff failed"
                pickedPath != null -> "Ready to compare against the picked file"
                else -> "Pick the older $fileKind to compare against"
            },
            color = colors.textSecondary,
            fontSize = 11.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )

        Spacer(Modifier.height(10.dp))

        when {
            loading -> {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(22.dp),
                        color = colors.primary,
                        strokeWidth = 2.5.dp
                    )
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = "Comparing builds",
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )
                }
                DialogFooter { DialogCloseButton(onClick = onDismiss) }
                return@Column
            }
            error != null -> {
                Text(
                    text = error,
                    color = colors.fault,
                    fontSize = 11.5.sp,
                    modifier = Modifier.padding(top = 8.dp)
                )
                DialogFooter { DialogCloseButton(onClick = onDismiss) }
                return@Column
            }
            report == null -> {
                Text(
                    text = "The open file is the newer side. Pick the older build and run the diff.",
                    color = colors.textSecondary,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(top = 8.dp)
                )
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onPickOther, modifier = Modifier.weight(1f)) {
                        Text("Choose $fileKind", fontSize = 12.sp)
                    }
                    Button(
                        onClick = onRun,
                        enabled = pickedPath != null,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Run", fontSize = 12.sp)
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    text = pickedPath?.substringAfterLast('/') ?: "No file picked",
                    color = colors.address,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                DialogFooter { DialogCloseButton(onClick = onDismiss) }
                return@Column
            }
        }

        val rows = remember(report, query, statusFilter) {
            val needle = query.trim().lowercase()
            report.functions.filter { row ->
                val statusOk = when (statusFilter) {
                    "changed" -> row.status == "changed"
                    "added" -> row.status == "added"
                    "removed" -> row.status == "removed"
                    "unchanged" -> row.status == "unchanged"
                    else -> true
                }
                statusOk && (needle.isEmpty() || row.name.lowercase().contains(needle))
            }
        }

        if (selected == null) {
            val filters = listOf("all", "changed", "added", "removed", "unchanged") +
                listOfNotNull("strings".takeIf { report.stringTable != null })
            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.horizontalScroll(rememberScrollState())
            ) {
                filters.forEach { key ->
                    ChoiceChip(
                        label = key.replaceFirstChar { it.uppercase() },
                        selected = statusFilter == key,
                        onClick = { statusFilter = key }
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            BasicTextField(
                value = query,
                onValueChange = { query = it },
                singleLine = true,
                textStyle = androidx.compose.ui.text.TextStyle(
                    fontSize = 13.sp,
                    color = colors.textPrimary
                ),
                cursorBrush = SolidColor(colors.primary),
                modifier = Modifier.fillMaxWidth()
            ) { inner ->
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(40.dp)
                        .background(colors.card, RoundedCornerShape(10.dp))
                        .padding(horizontal = 12.dp)
                ) {
                    Text(
                        text = when {
                            query.isNotEmpty() -> ""
                            statusFilter == "strings" -> "Filter strings"
                            else -> "Filter functions"
                        },
                        color = colors.textSecondary,
                        fontSize = 13.sp,
                        maxLines = 1
                    )
                    inner()
                }
            }
            Spacer(Modifier.height(8.dp))
        }

        if (selected != null) {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f, fill = false),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                items(selected?.detail.orEmpty(), key = { it.kind + it.old?.address + it.new?.address }) { row ->
                    DiffDetailRowView(row)
                }
            }
        } else if (statusFilter == "strings") {
            StringTableChanges(
                changes = report.stringTable ?: DiffStringTable(),
                query = query.trim(),
                modifier = Modifier.weight(1f, fill = false)
            )
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f, fill = false),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                if (rows.isEmpty()) {
                    item {
                        Text(
                            text = if (query.isBlank()) "No function rows on this page." else "No match for \"${query.trim()}\".",
                            color = colors.textSecondary,
                            fontSize = 12.sp,
                            modifier = Modifier.padding(vertical = 16.dp)
                        )
                    }
                } else {
                    // Names repeat (static functions of the same name); a row is
                    // its pair of addresses.
                    items(rows, key = { "${it.status}:${it.old?.address}:${it.new?.address}:${it.name}" }) { row ->
                        FunctionDiffRowView(
                            row = row,
                            selected = false,
                            onClick = { selected = row }
                        )
                    }
                }
            }
        }
        DialogFooter { DialogCloseButton(onClick = onDismiss) }
    }
}

/** Strings only one of the bundles has: removed ones first, then the new ones. */
@Composable
private fun StringTableChanges(changes: DiffStringTable, query: String, modifier: Modifier = Modifier) {
    val colors = LocalELFTraceColors.current
    val rows = remember(changes, query) {
        (changes.removedValues.map { "−" to it } + changes.addedValues.map { "+" to it })
            .filter { (_, value) -> query.isEmpty() || value.contains(query, ignoreCase = true) }
    }
    val missing = changes.added + changes.removed - changes.addedValues.size - changes.removedValues.size
    Text(
        text = "${plural(changes.removed, "string")} removed   ${changes.added} added",
        color = colors.textSecondary,
        fontSize = 11.sp,
        modifier = Modifier.padding(bottom = 6.dp)
    )
    LazyColumn(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        if (rows.isEmpty()) {
            item {
                Text(
                    text = if (query.isEmpty()) "Both string tables hold the same text." else "No match for \"$query\".",
                    color = colors.textSecondary,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(vertical = 16.dp)
                )
            }
        }
        items(rows) { (sign, value) ->
            Row(Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 5.dp)) {
                Text(
                    text = sign,
                    color = if (sign == "+") colors.primary else colors.fault,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    modifier = Modifier
                        .width(16.dp)
                        .semantics { contentDescription = if (sign == "+") "added" else "removed" }
                )
                Text(
                    text = value,
                    color = colors.textPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.5.sp,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        if (missing > 0) {
            item {
                Text(
                    text = "${"%,d".format(missing)} more are not listed.",
                    color = colors.textSecondary,
                    fontSize = 11.sp,
                    modifier = Modifier.padding(6.dp)
                )
            }
        }
    }
}

/** `#12` in a bundle, the address in a library. */
private fun place(ref: DiffFunctionRef?): String = ref?.id?.let { "#$it" } ?: ref?.address.orEmpty()

/** `old → new · 3 unchanged · 2 changed · 1 added · 1 removed`. */
internal fun summaryLine(report: BuildDiffReport): String = buildString {
    append(report.old.path.substringAfterLast('/'))
    append(" → ")
    append(report.new.path.substringAfterLast('/'))
    append("   ")
    append(report.unchanged)
    append(" unchanged   ")
    append(report.changed)
    append(" changed   ")
    append(report.added)
    append(" added   ")
    append(report.removed)
    append(" removed")
}

/** The colour a status badge gets: warm rust for a change, gold for a delta. */
internal fun statusColor(status: String, colors: ELFTraceColors): Color = when (status) {
    "changed" -> colors.fault
    "added", "removed" -> colors.annotation
    else -> colors.textSecondary
}

internal fun statusLabel(status: String): String = when (status) {
    "unchanged" -> "same"
    "changed" -> "changed"
    "added" -> "added"
    "removed" -> "removed"
    else -> status
}

/** `0.85` -> `"85%"`; a similarity that rounds to 100% is shown as 100%. */
internal fun percent(value: Double): String {
    val shown = if (value >= 0.995) 100 else (value * 100).toInt().coerceIn(0, 100)
    return "$shown%"
}

@Composable
private fun FunctionDiffRowView(
    row: DiffFunction,
    selected: Boolean,
    onClick: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    FlatRow(
        onClick = onClick,
        onClickLabel = "Open ${row.name} side by side",
        selected = selected
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                text = row.name,
                color = colors.textPrimary,
                fontFamily = FontFamily.Monospace,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = diffRowSubLine(row),
                color = colors.textSecondary,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.width(8.dp))
        Text(
            text = statusLabel(row.status),
            color = statusColor(row.status, colors),
            fontFamily = FontFamily.Monospace,
            fontSize = 10.5.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1
        )
    }
}

internal fun diffRowSubLine(row: DiffFunction): String = when (row.status) {
    "added" -> "new · ${place(row.new)}"
    "removed" -> "old · ${place(row.old)}"
    "unchanged" -> "same · ${percent(row.similarity)}"
    else -> buildString {
        append("similar ${percent(row.similarity)}")
        if (row.stringsAdded.isNotEmpty()) {
            append("   +${row.stringsAdded.size} str")
        }
        if (row.stringsRemoved.isNotEmpty()) {
            append("   -${row.stringsRemoved.size} str")
        }
        if (row.callsAdded.isNotEmpty()) {
            append("   +${row.callsAdded.size} call")
        }
        if (row.callsRemoved.isNotEmpty()) {
            append("   -${row.callsRemoved.size} call")
        }
    }
}

/** One side-by-side line: old on the left, new on the right. */
@Composable
private fun DiffDetailRowView(row: DiffDetailRow) {
    val colors = LocalELFTraceColors.current
    val same = row.kind == "same"
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(
                if (same) Color.Transparent else colors.card.copy(alpha = 0.35f),
                RoundedCornerShape(4.dp)
            )
            .padding(horizontal = 6.dp, vertical = 4.dp)
    ) {
        Column(Modifier.weight(1f)) {
            DetailText(row.old, colors.textSecondary)
        }
        Spacer(Modifier.width(6.dp))
        Column(Modifier.weight(1f)) {
            DetailText(row.new, if (same) colors.textSecondary else colors.textPrimary)
        }
    }
}

@Composable
private fun DetailText(ref: io.elftrace.app.core.models.DiffDetailRef?, color: Color) {
    if (ref == null) {
        Text("", fontSize = 10.sp)
        return
    }
    val colors = LocalELFTraceColors.current
    Text(
        text = ref.address,
        color = colors.address,
        fontFamily = FontFamily.Monospace,
        fontSize = 9.sp,
        maxLines = 1
    )
    Text(
        text = ref.text,
        color = color,
        fontFamily = FontFamily.Monospace,
        fontSize = 10.sp,
        lineHeight = 13.sp,
        maxLines = 2,
        softWrap = true,
        overflow = TextOverflow.Ellipsis
    )
}

