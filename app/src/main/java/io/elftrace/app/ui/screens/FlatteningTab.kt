package io.elftrace.app.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.Messages
import io.elftrace.app.core.models.CffFunction
import io.elftrace.app.core.models.CffNode
import io.elftrace.app.core.models.CffPlan
import io.elftrace.app.core.models.CffScan
import io.elftrace.app.core.models.cffAddress
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.viewmodel.Flattening
import io.elftrace.app.viewmodel.Load

/** Where one step goes, as a line of text. */
internal fun cffStep(node: CffNode): String = node.address + " → " + when (node.kind) {
    "two" -> "${node.next.getOrElse(0) { "?" }} if ${cffCondition(node.condition)}, else ${node.next.getOrElse(1) { "?" }}"
    "several" -> "one of " + node.next.joinToString(", ")
    "unresolved" -> "not known: ${node.why.orEmpty()}"
    else -> node.next.firstOrNull() ?: "?"
}

/** The processor's short name for a condition, in words. */
private fun cffCondition(code: String?): String = when (code) {
    "eq", "e" -> "equal"
    "ne" -> "not equal"
    "lt", "l" -> "less"
    "le" -> "less or equal"
    "gt", "g" -> "greater"
    "ge" -> "greater or equal"
    "lo", "b" -> "below"
    "ls", "be" -> "below or equal"
    "hi", "a" -> "above"
    "hs", "ae" -> "above or equal"
    "mi", "s" -> "negative"
    "pl", "ns" -> "not negative"
    "vs", "o" -> "overflow"
    "vc", "no" -> "no overflow"
    "p" -> "parity even"
    "np" -> "parity odd"
    else -> code ?: "true"
}

/**
 * Flattened control flow: the functions the scan recognizes, and for one of
 * them where each step really goes, with the patches that make the jumps direct.
 * [current] is the function open in the code views, 0 for none.
 */
@Composable
internal fun ColumnScope.FlatteningTab(flattening: Flattening, current: Long, onOpen: (Long) -> Unit) {
    val function by flattening.function.state.collectAsState()
    if (function == Load.Idle) {
        FlattenedList(flattening, current)
    } else {
        BackHandler { flattening.back() }
        FlattenedFunction(flattening, function, onOpen)
    }
}

@Composable
private fun ColumnScope.FlattenedList(flattening: Flattening, current: Long) {
    val colors = LocalELFTraceColors.current
    val scan by flattening.scan.state.collectAsState()
    Text(
        "Some protectors hide the order of a function's steps behind one loop that picks the next step " +
            "from a number. Running the function in the emulator recovers the order.",
        color = colors.textSecondary,
        fontSize = SmallText,
        lineHeight = 15.sp
    )
    Spacer(Modifier.height(6.dp))
    Row(
        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        SmallAction("Find flattened functions", colors.primary) { flattening.find() }
        if (current != 0L) SmallAction("Check this function", colors.primary) { flattening.open(current) }
    }
    Spacer(Modifier.height(6.dp))
    if (scan == Load.Idle) return
    LoadContent(scan, "Looking for dispatchers…", flattening::find) { found -> FoundList(flattening, found) }
}

@Composable
private fun ColumnScope.FoundList(flattening: Flattening, found: CffScan) {
    val colors = LocalELFTraceColors.current
    Text(
        "${counted(found.flattened_count, "flattened function")} · ${found.scanned} looked at" +
            (if (found.not_scanned > 0) " · ${found.not_scanned} not looked at" else "") +
            (if (found.not_confirmed > 0) " · ${found.not_confirmed} not confirmed" else ""),
        color = colors.primary,
        fontSize = SmallText,
        fontWeight = FontWeight.SemiBold
    )
    Spacer(Modifier.height(4.dp))
    if (found.functions.isEmpty()) {
        Text(
            "None recognized. That does not mean the code is not obfuscated in another way.",
            color = colors.textSecondary,
            fontSize = 12.sp
        )
        return
    }
    LazyColumn(
        modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
        verticalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        items(found.functions) { hit ->
            Column(
                Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(colors.card)
                    .clickable(onClickLabel = tr("Open function")) { flattening.open(cffAddress(hit.address)) }
                    .heightIn(min = rowHeight())
                    .padding(horizontal = 9.dp, vertical = 7.dp)
            ) {
                Text(
                    hit.name,
                    color = colors.textPrimary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = 11.5.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    "${hit.address} · ${counted(hit.cases, "step")}",
                    color = colors.address,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = SmallText
                )
            }
        }
    }
}

@Composable
private fun ColumnScope.FlattenedFunction(
    flattening: Flattening,
    state: Load<CffFunction>,
    onOpen: (Long) -> Unit
) {
    val colors = LocalELFTraceColors.current
    Row { SmallAction("Back to the list", colors.textSecondary) { flattening.back() } }
    Spacer(Modifier.height(6.dp))
    LoadContent(state, "Emulating the function…", flattening::retry) { reply ->
        val recovery = reply.recovery
        Text(
            "${recovery.function} · ${recovery.address}",
            color = colors.textPrimary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.5.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(Modifier.height(4.dp))
        reply.refused?.let {
            Text("No patch: $it", color = colors.annotation, fontSize = SmallText, lineHeight = 15.sp)
        }
        reply.plan?.let { PlanActions(flattening, it) }
        Spacer(Modifier.height(4.dp))
        Steps(reply, onOpen)
    }
}

@Composable
private fun PlanActions(flattening: Flattening, plan: CffPlan) {
    val colors = LocalELFTraceColors.current
    val applied by flattening.applied.collectAsState()
    val writing by flattening.writing.collectAsState()
    var confirm by remember { mutableStateOf(false) }
    val report: (String, Boolean) -> Unit = { text, failed -> Messages.show(text, error = failed) }
    Text(
        "${counted(plan.patches.size, "jump")} can be made direct, ${plan.left.size} left alone. " +
            "The patched copy behaved the same on ${counted(plan.paths_compared, "path")} and " +
            "${counted(plan.runs_compared, "run")} in the emulator.",
        color = colors.textSecondary,
        fontSize = SmallText,
        lineHeight = 15.sp
    )
    Spacer(Modifier.height(4.dp))
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        if (applied == null) {
            SmallAction("Apply patches", colors.primary) { if (!writing) confirm = true }
        } else {
            Text(tr("PATCHED"), color = colors.address, fontSize = SmallText, fontWeight = FontWeight.Bold)
            SmallAction("Take back", colors.primary) { flattening.takeBack(report) }
        }
    }
    if (confirm) {
        AlertDialog(
            onDismissRequest = { confirm = false },
            title = { Text(tr("Make the jumps direct?")) },
            text = {
                Text(
                    "Each patched step then goes straight to the next, past the dispatcher. The comparison in " +
                        "the emulator does not enter the functions this one calls, so it is strong evidence, not " +
                        "a proof. Every patch can be undone."
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirm = false
                    flattening.apply(report)
                }) { Text(tr("Apply")) }
            },
            dismissButton = { TextButton(onClick = { confirm = false }) { Text(tr("Cancel")) } }
        )
    }
}

@Composable
private fun ColumnScope.Steps(reply: CffFunction, onOpen: (Long) -> Unit) {
    val colors = LocalELFTraceColors.current
    val left = reply.plan?.left.orEmpty()
    LazyColumn(
        modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        item { AutoSectionHeader("Where each step goes") }
        item { StepRow("Start " + cffStep(reply.recovery.entry)) { onOpen(cffAddress(reply.recovery.entry.address)) } }
        items(reply.recovery.cases) { node -> StepRow(cffStep(node)) { onOpen(cffAddress(node.address)) } }
        if (left.isNotEmpty()) {
            item { AutoSectionHeader("Left as they are") }
            items(left) { way ->
                val where = way.at ?: way.case
                Text(
                    "$where: ${way.why}",
                    color = colors.textSecondary,
                    fontSize = SmallText,
                    modifier = Modifier.fillMaxWidth().heightIn(min = rowHeight()).clickable(onClickLabel = tr("Open address")) { onOpen(cffAddress(where)) }.padding(vertical = 3.dp)
                )
            }
        }
    }
}

@Composable
private fun StepRow(text: String, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Text(
        text,
        color = colors.textPrimary,
        fontFamily = LocalCodeFontFamily.current,
        fontSize = SmallText,
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(colors.card)
            .clickable(onClick = onClick)
            .padding(horizontal = 9.dp, vertical = 7.dp)
    )
}
