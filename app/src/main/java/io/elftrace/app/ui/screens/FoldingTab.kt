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
import io.elftrace.app.core.models.BcfBranch
import io.elftrace.app.core.models.BcfFunction
import io.elftrace.app.core.models.BcfScan
import io.elftrace.app.core.models.cffAddress
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.viewmodel.BranchFolding
import io.elftrace.app.viewmodel.Load

/** What a branch always does, as a line of text. */
internal fun foldLine(branch: BcfBranch): String =
    "${branch.address}: ${branch.instruction} → " +
        if (branch.taken) "always goes to ${branch.target}" else "never jumps"

/** The globals that decide it, with what they hold. */
internal fun foldReads(branch: BcfBranch): String =
    "decided by " + branch.reads.joinToString(", ") { "${it.name ?: it.address} = ${it.value}" }

/**
 * Branches that always go one way: the functions that have them, and for one of
 * them each branch with the data that decides it. [current] is the function open
 * in the code views, 0 for none.
 */
@Composable
internal fun ColumnScope.FoldingTab(folding: BranchFolding, current: Long, onOpen: (Long) -> Unit) {
    val function by folding.function.state.collectAsState()
    if (function == Load.Idle) {
        FoldableList(folding, current)
    } else {
        BackHandler { folding.back() }
        FoldableFunction(folding, function, onOpen)
    }
}

@Composable
private fun ColumnScope.FoldableList(folding: BranchFolding, current: Long) {
    val colors = LocalELFTraceColors.current
    val scan by folding.scan.state.collectAsState()
    Text(
        "Some protectors add branches that always go one way, so that code which never runs looks real. " +
            "A branch is offered here only when nothing in the library can change what it tests.",
        color = colors.textSecondary,
        fontSize = SmallText,
        lineHeight = 15.sp
    )
    Spacer(Modifier.height(6.dp))
    Row(
        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        SmallAction("Find fake branches", colors.primary) { folding.find() }
        if (current != 0L) SmallAction("Check this function", colors.primary) { folding.open(current) }
    }
    Spacer(Modifier.height(6.dp))
    if (scan == Load.Idle) return
    LoadContent(scan, "Looking for fixed branches…", folding::find) { found -> FoundBranches(folding, found) }
}

@Composable
private fun ColumnScope.FoundBranches(folding: BranchFolding, found: BcfScan) {
    val colors = LocalELFTraceColors.current
    Text(
        "${counted(found.foldable_count, "function")} with fake branches · ${found.scanned} looked at" +
            (if (found.not_scanned > 0) " · ${found.not_scanned} not looked at" else ""),
        color = colors.primary,
        fontSize = SmallText,
        fontWeight = FontWeight.SemiBold
    )
    Spacer(Modifier.height(4.dp))
    if (found.functions.isEmpty()) {
        Text(
            "None proven. That does not mean there are none: a branch is left out when its data might change.",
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
                    .clickable(onClickLabel = tr("Open function")) { folding.open(cffAddress(hit.address)) }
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
                    "${hit.address} · ${hit.branches} " + if (hit.branches == 1) "branch" else "branches",
                    color = colors.address,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = SmallText
                )
            }
        }
    }
}

@Composable
private fun ColumnScope.FoldableFunction(folding: BranchFolding, state: Load<BcfFunction>, onOpen: (Long) -> Unit) {
    val colors = LocalELFTraceColors.current
    Row { SmallAction("Back to the list", colors.textSecondary) { folding.back() } }
    Spacer(Modifier.height(6.dp))
    LoadContent(state, "Checking the function…", folding::retry) { reply ->
        Text(
            "${reply.function} · ${reply.address}",
            color = colors.textPrimary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.5.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(Modifier.height(4.dp))
        if (reply.branches.isEmpty()) {
            Text(
                "No branch here is proven to go one way every time.",
                color = colors.annotation,
                fontSize = SmallText,
                lineHeight = 15.sp
            )
        } else {
            FoldActions(folding, reply)
        }
        Spacer(Modifier.height(4.dp))
        Branches(reply, onOpen)
    }
}

@Composable
private fun FoldActions(folding: BranchFolding, reply: BcfFunction) {
    val colors = LocalELFTraceColors.current
    val applied by folding.applied.collectAsState()
    val writing by folding.writing.collectAsState()
    var confirm by remember { mutableStateOf(false) }
    val report: (String, Boolean) -> Unit = { text, failed -> Messages.show(text, error = failed) }
    val count = reply.branches.size
    Text(
        "$count " + (if (count == 1) "branch" else "branches") + " can be folded, ${reply.left.size} left alone. " +
            "The patched copy behaved the same on ${counted(reply.runs_compared, "run")} in the emulator.",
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
            SmallAction("Take back", colors.primary) { folding.takeBack(report) }
        }
    }
    if (confirm) {
        AlertDialog(
            onDismissRequest = { confirm = false },
            title = { Text(tr("Fold these branches?")) },
            text = {
                Text(
                    "Each one becomes a plain jump, or a NOP that does nothing. The comparison in the emulator " +
                        "does not enter the functions this one calls, so it is strong evidence, not a proof. " +
                        "Every patch can be undone."
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirm = false
                    folding.apply(report)
                }) { Text(tr("Apply")) }
            },
            dismissButton = { TextButton(onClick = { confirm = false }) { Text(tr("Cancel")) } }
        )
    }
}

@Composable
private fun ColumnScope.Branches(reply: BcfFunction, onOpen: (Long) -> Unit) {
    val colors = LocalELFTraceColors.current
    LazyColumn(
        modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        if (reply.branches.isNotEmpty()) item { AutoSectionHeader("Always the same way") }
        items(reply.branches) { branch ->
            Column(
                Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(colors.card)
                    .clickable { onOpen(cffAddress(branch.address)) }
                    .padding(horizontal = 9.dp, vertical = 7.dp)
            ) {
                Text(
                    foldLine(branch),
                    color = colors.textPrimary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = SmallText
                )
                Text(
                    foldReads(branch),
                    color = colors.textSecondary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = SmallText
                )
            }
        }
        if (reply.left.isNotEmpty()) {
            item { AutoSectionHeader("Left as they are") }
            items(reply.left) { branch ->
                Text(
                    "${branch.address}: ${branch.why}",
                    color = colors.textSecondary,
                    fontSize = SmallText,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onOpen(cffAddress(branch.address)) }
                        .padding(vertical = 3.dp)
                )
            }
        }
    }
}
