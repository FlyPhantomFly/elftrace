package io.elftrace.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountTree
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DataObject
import androidx.compose.material.icons.filled.Difference
import androidx.compose.material.icons.filled.Extension
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.ManageSearch
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.TextFields
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.ui.theme.Eyebrow
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.IdentifyPhase
import io.elftrace.app.viewmodel.Load
import io.elftrace.app.viewmodel.OpenKind
import io.elftrace.app.viewmodel.Tool
import io.elftrace.app.viewmodel.toolsFor

/** What a tool is doing or last said, for its card. */
internal data class ToolStatus(val result: String? = null, val running: Boolean = false)

/** The Analysis screen's first tab: every tool that works on what is open. */
@Composable
fun ToolsScreen(viewModel: ELFTraceViewModel) {
    val elf by viewModel.elfInfo.collectAsState()
    val bundle by viewModel.hermesSummary.collectAsState()
    val source by viewModel.apkSource.collectAsState()
    val open = when {
        elf != null -> OpenKind.Elf
        bundle != null -> OpenKind.Bundle
        else -> OpenKind.None
    }
    ToolsPane(toolsFor(open, source != null), toolStatuses(viewModel), viewModel.tools::open)
}

@Composable
private fun toolStatuses(viewModel: ELFTraceViewModel): Map<Tool, ToolStatus> {
    val results by viewModel.tools.results.collectAsState()
    val insights = viewModel.insights
    val security by viewModel.securityCheck.state.collectAsState()
    val graph by insights.callGraph.state.collectAsState()
    val heat by insights.heatmap.state.collectAsState()
    val clones by insights.clones.state.collectAsState()
    val deobf by insights.deobf.state.collectAsState()
    val identify by viewModel.functionIdentifier.state.collectAsState()
    val links by viewModel.nativeLinks.collectAsState()
    val linksLoading by viewModel.nativeLinksLoading.collectAsState()
    return results.mapValues { ToolStatus(it.value) } + mapOf(
        Tool.Security to ToolStatus(
            security.value?.let { "${it.scan.radar_score}/100, ${plural(it.scan.findings.size, "finding")}" },
            security.loading
        ),
        Tool.CallGraph to graph.status { plural(it.edges, "call") },
        Tool.StringHeat to heat.status { plural(it.rows.size, "function") },
        Tool.Clones to clones.status { plural(it.size, "group") },
        Tool.Deobfuscation to deobf.status {
            plural(it.decoded.size + it.emulated.size + it.stack_strings.size + it.patterns.size, "finding")
        },
        Tool.Libraries to ToolStatus(
            (identify.phase as? IdentifyPhase.Named)?.let { "${it.count} named" },
            identify.visible && identify.phase == IdentifyPhase.Searching
        ),
        Tool.NativeLinks to ToolStatus(links?.let { "${it.resolved} of ${it.declared} linked" }, linksLoading)
    )
}

private fun <T> Load<T>.status(say: (T) -> String): ToolStatus = when (this) {
    is Load.Done -> ToolStatus(say(value))
    is Load.Failed -> ToolStatus(message)
    Load.Busy -> ToolStatus(running = true)
    Load.Idle -> ToolStatus()
}

@Composable
internal fun ToolsPane(tools: List<Tool>, statuses: Map<Tool, ToolStatus>, onOpen: (Tool) -> Unit) {
    val colors = LocalELFTraceColors.current
    if (tools.isEmpty()) {
        Text(
            tr("Open a library, a bundle or an app, and the tools for it appear here."),
            color = colors.textSecondary,
            fontSize = 13.sp,
            lineHeight = 19.sp,
            modifier = Modifier.fillMaxWidth().padding(21.dp)
        )
        return
    }
    LazyVerticalGrid(
        columns = GridCells.Adaptive(300.dp),
        modifier = Modifier.fillMaxSize().background(colors.bg),
        contentPadding = PaddingValues(start = 12.dp, end = 12.dp, bottom = 16.dp)
    ) {
        tools.groupBy { it.group }.forEach { (group, members) ->
            item(key = group, span = { GridItemSpan(maxLineSpan) }) {
                Eyebrow(group.title.uppercase(), Modifier.padding(start = 9.dp, top = 14.dp, bottom = 4.dp))
            }
            items(members, key = { it }) { tool ->
                ToolCard(tool, statuses[tool] ?: ToolStatus()) { onOpen(tool) }
            }
        }
    }
}

@Composable
private fun ToolCard(tool: Tool, status: ToolStatus, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Row(
        Modifier
            .padding(3.dp)
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(colors.surface)
            .clickable(role = Role.Button, onClick = onClick)
            .heightIn(min = 60.dp)
            .padding(horizontal = 12.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.size(22.dp), contentAlignment = Alignment.Center) {
            if (status.running) {
                CircularProgressIndicator(Modifier.size(18.dp), color = colors.alive, strokeWidth = 2.dp)
            } else {
                Icon(tool.icon, contentDescription = null, tint = colors.primary, modifier = Modifier.size(20.dp))
            }
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(tr(tool.title), color = colors.textPrimary, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold)
            Text(tool.about, color = colors.textSecondary, fontSize = 12.sp, lineHeight = 16.sp)
            status.result?.let {
                Text(it, color = colors.address, fontSize = 12.sp, modifier = Modifier.padding(top = 2.dp))
            }
        }
    }
}

private val Tool.icon: ImageVector
    get() = when (this) {
        Tool.Security -> Icons.Default.Security
        Tool.CallGraph -> Icons.Default.AccountTree
        Tool.StringHeat -> Icons.Default.TextFields
        Tool.Clones -> Icons.Default.ContentCopy
        Tool.Deobfuscation -> Icons.Default.LockOpen
        Tool.Recover -> Icons.Default.ManageSearch
        Tool.Libraries -> Icons.Default.Extension
        Tool.Il2Cpp -> Icons.Default.DataObject
        Tool.Signatures -> Icons.Default.Fingerprint
        Tool.CompareBuilds -> Icons.Default.Difference
        Tool.NativeLinks -> Icons.Default.Link
        Tool.CrashReport -> Icons.Default.BugReport
    }
