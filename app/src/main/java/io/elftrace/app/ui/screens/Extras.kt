package io.elftrace.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.Load
import io.elftrace.app.viewmodel.Screen

/** An analysis that is running, one that failed with a way to try again, or its [content]. */
@Composable
internal fun <T> ColumnScope.LoadContent(
    state: Load<T>,
    busy: String,
    onRetry: () -> Unit,
    content: @Composable ColumnScope.(T) -> Unit
) {
    val colors = LocalELFTraceColors.current
    when (state) {
        is Load.Done -> content(state.value)
        is Load.Failed -> {
            Text(
                state.message,
                color = colors.fault,
                fontSize = 12.sp,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
            )
            TextButton(onClick = onRetry) { Text(tr("Try again")) }
        }
        else -> Row(verticalAlignment = Alignment.CenterVertically) {
            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = colors.primary)
            Spacer(Modifier.width(8.dp))
            Text(busy, color = colors.textSecondary, fontSize = 12.sp)
        }
    }
}

/**
 * Call-graph explorer: every caller -> callee edge of the image, filterable by
 * function name. Tapping an edge opens its target in Disasm.
 */
@Composable
fun CallGraphSheet(viewModel: ELFTraceViewModel, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val state by viewModel.insights.callGraph.state.collectAsState()
    val graph = (state as? Load.Done)?.value
    var query by remember { mutableStateOf("") }
    LaunchedEffect(state) { if (state == Load.Idle) viewModel.insights.loadCallGraph() }
    val rows = remember(graph, query) {
        val all = graph?.rows.orEmpty()
        if (query.isBlank()) {
            all
        } else {
            all.filter {
                it.from_name.contains(query, ignoreCase = true) ||
                    it.to_name.contains(query, ignoreCase = true) ||
                    "0x%08X".format(it.to).contains(query.removePrefix("0x"), ignoreCase = true)
            }
        }
    }
    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surface,
            border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
        ) {
            Column(Modifier.fillMaxWidth().padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(tr("Call graph"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
                    Spacer(Modifier.weight(1f))
                    if (graph != null) {
                        Text(
                            "${rows.size} of ${graph.edges} edges" + (if (graph.truncated) " · truncated" else ""),
                            color = colors.textSecondary, fontSize = SmallText
                        )
                    }
                }
                Spacer(Modifier.height(6.dp))
                BasicTextField(
                    value = query,
                    onValueChange = { query = it },
                    singleLine = true,
                    textStyle = androidx.compose.ui.text.TextStyle(
                        color = colors.textPrimary,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = 12.sp
                    ),
                    cursorBrush = SolidColor(colors.primary),
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.card, RoundedCornerShape(8.dp))
                        .padding(horizontal = 10.dp, vertical = 8.dp),
                    decorationBox = { inner ->
                        if (query.isEmpty()) {
                            Text(
                                tr("Filter by function or address"),
                                color = colors.textSecondary,
                                fontFamily = LocalCodeFontFamily.current,
                                fontSize = 11.sp
                            )
                        }
                        inner()
                    }
                )
                Spacer(Modifier.height(8.dp))
                LoadContent(state, "Reading every call…", viewModel.insights::loadCallGraph) {
                    if (rows.isEmpty()) {
                        Text(
                            if (query.isBlank()) "No calls between functions found." else "No call matches the filter.",
                            color = colors.textSecondary, fontSize = 12.sp
                        )
                    }
                    LazyColumn(
                        modifier = Modifier.weight(1f, fill = false),
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        items(rows, key = { it.key }) { row ->
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(6.dp))
                                    .clickable {
                                        viewModel.selectFunction(row.to, row.to_name)
                                        viewModel.navigateTo(Screen.Code)
                                        onDismiss()
                                    }
                                    .padding(horizontal = 6.dp, vertical = 5.dp)
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        row.from_name,
                                        color = colors.textPrimary,
                                        fontFamily = LocalCodeFontFamily.current,
                                        fontSize = 11.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        "-> ${row.to_name}",
                                        color = colors.primary,
                                        fontFamily = LocalCodeFontFamily.current,
                                        fontSize = 11.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                Text(
                                    "0x%08X".format(row.to),
                                    color = colors.address,
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = SmallText
                                )
                                if (row.count > 1) {
                                    Spacer(Modifier.width(6.dp))
                                    MetaChip("x${row.count}")
                                }
                            }
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth().padding(top = 10.dp),
                    horizontalArrangement = Arrangement.End
                ) {
                    DialogCloseButton(onClick = onDismiss)
                }
            }
        }
    }
}
