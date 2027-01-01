package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.PackageHermes
import io.elftrace.app.core.models.PackageHermesFunction
import io.elftrace.app.core.models.PackageHermesPage
import io.elftrace.app.core.models.PackageXref
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.tr

/**
 * Package cards that survive the tab: the Hermes bundle row and the
 * cross-reference card are still rendered and snapshot-tested on their own,
 * even though nothing in the app opens them now.
 */

@Composable
internal fun HermesRow(
    bundle: PackageHermes,
    selected: Boolean = false,
    page: PackageHermesPage? = null,
    loading: Boolean = false,
    error: String? = null,
    filter: String = "",
    onLookup: (filter: String) -> Unit = {},
    onMore: (filter: String) -> Unit = {}
) {
    val colors = LocalELFTraceColors.current
    var expanded by rememberSaveable(bundle.name) { mutableStateOf(false) }
    var name by rememberSaveable(bundle.name) { mutableStateOf(filter) }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
            Text(
                bundle.name,
                fontSize = 14.sp,
                fontFamily = LocalCodeFontFamily.current,
                color = colors.textPrimary
            )
            val summary = bundle.summary
            Text(
                when {
                    summary != null -> buildString {
                        append(formatCount(summary.functions))
                        append(" ${pluralNoun(summary.functions, "function")} · ")
                        append(formatCount(summary.strings))
                        append(" ${pluralNoun(summary.strings, "string")} · ")
                        append(formatSize(bundle.size))
                    }

                    else -> formatSize(bundle.size)
                },
                fontSize = 11.sp,
                color = colors.textSecondary
            )
            (bundle.error ?: bundle.summary?.emit_error)?.let {
                Text(it, fontSize = 11.sp, color = colors.annotation)
            }
            summary?.let { summary ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .padding(top = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    MetaChip("v${summary.version}")
                    Spacer(Modifier.width(6.dp))
                    MetaChip(
                        if (summary.roundtrip_identical) {
                            "lossless emit verified"
                        } else {
                            "read-only, emit not lossless"
                        }
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    singleLine = true,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp),
                    textStyle = androidx.compose.ui.text.TextStyle(
                        fontSize = 12.sp,
                        fontFamily = LocalCodeFontFamily.current
                    ),
                    placeholder = {
                        Text("Name filter, e.g. render", fontSize = 12.sp, color = colors.textSecondary)
                    },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = colors.primary,
                        unfocusedBorderColor = colors.border,
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary,
                        cursorColor = colors.primary
                    )
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    tr(if (expanded) "Reload" else "Decompile"),
                    fontSize = 12.sp,
                    color = colors.primary,
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .clickable {
                            expanded = true
                            onLookup(name)
                        }
                        .padding(horizontal = 8.dp, vertical = 12.dp)
                )
            }
            if (expanded) {
                HermesFunctions(
                    page = page,
                    loading = loading,
                    error = error,
                    selected = selected,
                    onMore = { onMore(name) }
                )
            }
        }
    }
}

/** The decompiled functions of one bundle, one collapsible block of JS each. */
@Composable
internal fun HermesFunctions(
    page: PackageHermesPage?,
    loading: Boolean,
    error: String?,
    selected: Boolean,
    onMore: () -> Unit = {}
) {
    val colors = LocalELFTraceColors.current
    when {
        selected && loading && (page?.functions.isNullOrEmpty()) -> Row(
            modifier = Modifier.padding(top = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = colors.primary)
            Spacer(Modifier.width(8.dp))
            Text("Decompiling", fontSize = 11.sp, color = colors.textSecondary)
        }

        error != null -> Text(error, fontSize = 11.sp, color = colors.annotation, modifier = Modifier.padding(top = 8.dp))

        !selected || page == null || page.functions.isEmpty() -> Text(
            "No function came out of this bundle",
            fontSize = 11.sp,
            color = colors.textSecondary,
            modifier = Modifier.padding(top = 8.dp)
        )

        else -> {
            val shown = page.functions.size
            Text(
                buildString {
                    append("Showing ")
                    append(formatCount(shown.toLong()))
                    append(" of ")
                    append(formatCount(page.matched.toLong()))
                    append(" reachable")
                    if (page.trustworthy < page.totalFunctions) {
                        append(" · ")
                        append(formatCount(page.trustworthy))
                        append(" of ")
                        append(formatCount(page.totalFunctions))
                        append(" headers resolved")
                    }
                },
                fontSize = 11.sp,
                color = colors.textSecondary,
                modifier = Modifier.padding(top = 8.dp)
            )
            page.functions.forEach { function ->
                HermesFunctionCard(function)
            }
            when {
                loading -> Row(
                    modifier = Modifier.padding(top = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = colors.primary)
                    Spacer(Modifier.width(8.dp))
                    Text("Decompiling more", fontSize = 11.sp, color = colors.textSecondary)
                }

                page.nextOffset != null -> TextButton(
                    onClick = onMore,
                    modifier = Modifier.padding(top = 4.dp)
                ) {
                    Text(tr("Show More"), fontSize = 12.sp, color = colors.primary)
                }
            }
        }
    }
}

@Composable
private fun HermesFunctionCard(function: PackageHermesFunction) {
    val colors = LocalELFTraceColors.current
    var open by rememberSaveable(function.index) { mutableStateOf(false) }
    val source = function.source
    val failure = function.error
    Column(Modifier.padding(top = 8.dp)) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(8.dp))
                .then(
                    if (source == null) Modifier else Modifier.clickable { open = !open }
                )
                .padding(vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                function.name.ifEmpty { "function #${function.index}" },
                fontSize = 12.sp,
                fontFamily = LocalCodeFontFamily.current,
                color = colors.textPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            if (source != null) {
                Spacer(Modifier.width(8.dp))
                Text(tr(if (open) "Hide" else "Show"), fontSize = 11.sp, color = colors.primary)
            }
        }
        when {
            failure != null -> Text(failure, fontSize = 11.sp, color = colors.annotation)
            open && source != null -> {
                if (source.isBlank()) {
                    Text(tr("Empty body"), fontSize = 11.sp, color = colors.textSecondary)
                } else {
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = colors.bg,
                        border = BorderStroke(1.dp, colors.border)
                    ) {
                        SelectionContainer {
                            Text(
                                source,
                                fontSize = 11.sp,
                                fontFamily = LocalCodeFontFamily.current,
                                color = colors.textPrimary,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(max = 360.dp)
                                    .horizontalScroll(rememberScrollState())
                                    .padding(8.dp)
                            )
                        }
                    }
                }
            }
        }
    }
}

/** Ask-the-bytecode card: who calls a method, what it calls, who reads a field. */
@Composable
internal fun CodeXrefCard(
    report: PackageXref?,
    loading: Boolean,
    error: String?,
    onQuery: (kind: String, target: String, className: String, mode: String) -> Unit
) {
    val colors = LocalELFTraceColors.current
    var kind by rememberSaveable { mutableStateOf("method") }
    var mode by rememberSaveable { mutableStateOf("callers") }
    var target by rememberSaveable { mutableStateOf("") }
    var className by rememberSaveable { mutableStateOf("") }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(Modifier.padding(16.dp)) {
            Text(
                tr("Cross-references"),
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary,
                modifier = Modifier.semantics { heading() }
            )
            Text(
                "Ask the bytecode: who calls a method, what it calls, which methods load a literal, touch a type, read or write a field.",
                fontSize = 11.sp,
                lineHeight = 15.sp,
                color = colors.textSecondary
            )

            val kinds = listOf("method" to "Method", "string" to "String", "type" to "Type", "field" to "Field")
            Spacer(Modifier.height(10.dp))
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                kinds.forEach { (value, label) ->
                    ComponentsPill(
                        label = label,
                        selected = kind == value,
                        onClick = {
                            kind = value
                            mode = when (value) {
                                "method" -> "callers"
                                "string" -> "loads"
                                "type" -> "refs"
                                else -> "readers"
                            }
                        }
                    )
                }
            }

            if (kind == "method" || kind == "field") {
                val modes = if (kind == "method") {
                    listOf("callers" to "Callers", "callees" to "Callees")
                } else {
                    listOf("readers" to "Readers", "writers" to "Writers")
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    modes.forEach { (value, label) ->
                        ComponentsPill(label = label, selected = mode == value, onClick = { mode = value })
                    }
                }
            }

            Spacer(Modifier.height(10.dp))
            OutlinedTextField(
                value = target,
                onValueChange = { target = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                textStyle = androidx.compose.ui.text.TextStyle(fontSize = 13.sp, fontFamily = LocalCodeFontFamily.current),
                label = {
                    Text(
                        tr(
                            when (kind) {
                                "string" -> "Literal"
                                "type" -> "Class"
                                "field" -> "Field name"
                                else -> "Method name"
                            }
                        ),
                        fontSize = 11.sp
                    )
                },
                colors = OutlinedTextFieldDefaults.colors(
                    focusedTextColor = colors.textPrimary,
                    unfocusedTextColor = colors.textPrimary,
                    focusedBorderColor = colors.primary,
                    unfocusedBorderColor = colors.border
                )
            )
            if (kind == "method" || kind == "field") {
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = className,
                    onValueChange = { className = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = androidx.compose.ui.text.TextStyle(fontSize = 13.sp, fontFamily = LocalCodeFontFamily.current),
                    label = { Text(tr("Class (optional, com.foo.Bar)"), fontSize = 11.sp) },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary,
                        focusedBorderColor = colors.primary,
                        unfocusedBorderColor = colors.border
                    )
                )
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                TextButton(
                    onClick = { onQuery(kind, target, className, mode) },
                    enabled = target.isNotBlank() && !loading
                ) { Text(tr("Look Up"), fontSize = 13.sp) }
                if (loading) {
                    Spacer(Modifier.width(10.dp))
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                }
            }

            when {
                error != null -> Text(error, fontSize = 11.sp, color = colors.annotation)
                report == null -> Text(
                    "No query yet. A miss reports the name was not found, which is not the same as having no callers.",
                    fontSize = 11.sp,
                    color = colors.textSecondary
                )

                else -> {
                    Text(
                        "${report.mode} · ${report.total} rows from ${report.methods_indexed} methods across ${report.dex_files} DEX",
                        fontSize = 11.sp,
                        color = colors.textSecondary
                    )
                    if (report.matched_keys.isNotEmpty()) {
                        Text(
                            report.matched_keys.take(4).joinToString("\n"),
                            fontSize = SmallText,
                            fontFamily = LocalCodeFontFamily.current,
                            color = colors.annotation
                        )
                    }
                    report.note?.let { note ->
                        Spacer(Modifier.height(4.dp))
                        Text(note, fontSize = 11.sp, color = colors.textSecondary)
                    }
                    if (report.skipped.isNotEmpty()) {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "Not indexed: ${report.skipped.take(3).joinToString("; ")}",
                            fontSize = SmallText,
                            color = colors.annotation
                        )
                    }
                    SelectionContainer {
                        Column(Modifier.padding(top = 6.dp)) {
                            report.hits.forEach { hit ->
                                Row(Modifier.fillMaxWidth().padding(vertical = 3.dp)) {
                                    Column(Modifier.weight(1f)) {
                                        Text(
                                            "${hit.`class`}->${hit.method}",
                                            fontSize = 11.sp,
                                            fontFamily = LocalCodeFontFamily.current,
                                            color = colors.textPrimary,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        if (hit.proto.isNotEmpty()) {
                                            Text(
                                                hit.proto,
                                                fontSize = SmallText,
                                                fontFamily = LocalCodeFontFamily.current,
                                                color = colors.textSecondary,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                    }
                                    hit.calls?.let { calls ->
                                        Spacer(Modifier.width(8.dp))
                                        MetaChip(if (calls == 1) "1 call" else "$calls calls")
                                    }
                                }
                            }
                        }
                    }
                    if (report.truncated) {
                        Spacer(Modifier.height(6.dp))
                        Text(
                            "Showing ${report.returned} of ${report.total}",
                            fontSize = 11.sp,
                            color = colors.textSecondary
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ComponentsPill(label: String, selected: Boolean, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = if (selected) colors.surface else colors.card,
        border = BorderStroke(1.dp, if (selected) colors.primary else colors.border),
        modifier = Modifier
            .minimumInteractiveComponentSize()
            .clip(RoundedCornerShape(8.dp))
            .clickable(onClick = onClick)
    ) {
        Text(
            label,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            fontSize = 11.sp,
            color = if (selected) colors.textPrimary else colors.textSecondary
        )
    }
}

@Composable
private fun MetaChip(text: String) {
    val colors = LocalELFTraceColors.current
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = colors.surface,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Text(
            text,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
            fontSize = SmallText,
            color = colors.textSecondary
        )
    }
}

private fun formatCount(value: Long): String = when {
    value >= 1_000_000 -> "%.1fM".format(value / 1_000_000.0)
    value >= 10_000 -> "%.1fk".format(value / 1_000.0)
    else -> value.toString()
}

internal fun formatSize(bytes: Long): String = when {
    bytes >= 1_048_576 -> "%.1f MB".format(bytes / 1_048_576.0)
    bytes >= 1024 -> "%.0f KB".format(bytes / 1024.0)
    else -> "$bytes B"
}
