package io.elftrace.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.SectionEntropy
import io.elftrace.app.core.models.SecurityFinding
import io.elftrace.app.core.models.SecurityReport
import io.elftrace.app.ui.theme.DialogSecondaryButton
import io.elftrace.app.ui.theme.Eyebrow
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.MetaChip
import io.elftrace.app.ui.theme.MetaTone
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.Loadable
import java.util.Locale

/** The Analysis screen's Security tab for the open library. */
@Composable
fun SecurityScreen(viewModel: ELFTraceViewModel) {
    val state by viewModel.securityCheck.state.collectAsState()
    val info by viewModel.elfInfo.collectAsState()
    // A patch or another library clears the answer while the tab is open.
    LaunchedEffect(info != null, state) { if (info != null) viewModel.securityCheck.show() }
    SecurityPane(
        open = info != null,
        state = state,
        onRetry = viewModel.securityCheck::start,
        onOpen = { address ->
            viewModel.loadHexDump(address)
            viewModel.codeSubTab.value = HEX_TAB
            viewModel.showCode()
        }
    )
}

private const val HEX_TAB = 3

/** What the library checks for, and how random its sections look. [onOpen] shows an address. */
@Composable
internal fun SecurityPane(
    open: Boolean,
    state: Loadable<SecurityReport>,
    onRetry: () -> Unit,
    onOpen: (Long) -> Unit
) {
    val colors = LocalELFTraceColors.current
    Box(Modifier.fillMaxSize().background(colors.bg).padding(horizontal = 12.dp)) {
        val report = state.value
        when {
            !open -> Hint("Open a library to check it for packers, root, emulator and debugger checks.")
            report != null -> Report(report, onOpen)
            state.error != null -> Column {
                Hint(state.error)
                DialogSecondaryButton("Try Again", onClick = onRetry, modifier = Modifier.padding(start = 9.dp))
            }
            else -> Hint("Checking the library")
        }
    }
}

@Composable
private fun Report(report: SecurityReport, onOpen: (Long) -> Unit) = LazyColumn(Modifier.fillMaxSize()) {
    val findings = report.scan.findings
    item { Verdict(report) }
    if (findings.isEmpty()) {
        item { Hint("No packer, protection, root, emulator or debugger check found, and no known cipher table.") }
    }
    findings.groupBy { it.category }.forEach { (category, found) ->
        item { Eyebrow("${category.uppercase(Locale.ROOT)}  ${found.size}", Modifier.padding(start = 9.dp, top = 14.dp, bottom = 4.dp)) }
        items(found) { Finding(it, onOpen) }
    }
    if (report.entropy.sections.isNotEmpty()) {
        item {
            Eyebrow("ENTROPY BY SECTION", Modifier.padding(start = 9.dp, top = 14.dp, bottom = 2.dp))
            Hint("Bits per byte. Code is about 6; compressed or encrypted bytes come close to 8.")
        }
        items(report.entropy.sections) { Section(it, onOpen) }
    }
    item { Spacer(Modifier.height(16.dp)) }
}

@Composable
private fun Verdict(report: SecurityReport) {
    val entropy = report.entropy
    val score = report.scan.radar_score
    val colors = LocalELFTraceColors.current
    Column(
        Modifier
            .padding(top = 8.dp)
            .fillMaxWidth()
            .background(colors.card, RoundedCornerShape(12.dp))
            .padding(horizontal = 14.dp, vertical = 12.dp)
    ) {
        Text(
            tr(if (entropy.is_likely_packed) "Looks packed or encrypted" else "Does not look packed"),
            color = if (entropy.is_likely_packed) colors.annotation else colors.address,
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold
        )
        Text(
            "Entropy of the whole file: ${bits(entropy.overall_entropy)} of 8",
            color = colors.textSecondary,
            fontSize = 11.5.sp,
            modifier = Modifier.padding(top = 4.dp)
        )
        Row(Modifier.padding(top = 10.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(
                "$score",
                color = when {
                    score >= 70 -> colors.changedReg
                    score >= 40 -> colors.annotation
                    else -> colors.address
                },
                fontSize = 24.sp,
                fontWeight = FontWeight.Bold
            )
            Text(
                "/ 100   Higher means the library spends more effort on hiding itself.",
                color = colors.textSecondary,
                fontSize = 11.5.sp,
                lineHeight = 16.sp,
                modifier = Modifier.padding(start = 6.dp)
            )
        }
    }
}

@Composable
private fun Finding(finding: SecurityFinding, onOpen: (Long) -> Unit) {
    val colors = LocalELFTraceColors.current
    // Bytes that no segment loads have no address to go to.
    val open: (() -> Unit)? = if (finding.address != 0L) ({ onOpen(finding.address) }) else null
    FlatRow(onClick = open, onClickLabel = "Show in the hex view") {
        Column(Modifier.weight(1f)) {
            Text(finding.name, color = colors.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
            Text(finding.description, color = colors.textSecondary, fontSize = 11.5.sp, lineHeight = 16.sp)
            Text(
                if (finding.address != 0L) "0x%08X".format(finding.address) else "file offset 0x%X".format(finding.offset),
                color = colors.address,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = SmallText
            )
        }
        Spacer(Modifier.width(8.dp))
        MetaChip(finding.severity, tone = if (finding.severity == "High") MetaTone.Annotation else MetaTone.Muted)
    }
}

@Composable
private fun Section(section: SectionEntropy, onOpen: (Long) -> Unit) {
    val colors = LocalELFTraceColors.current
    val tint = if (section.is_high_entropy) colors.annotation else colors.primary
    val open: (() -> Unit)? = if (section.address != 0L) ({ onOpen(section.address) }) else null
    FlatRow(onClick = open, onClickLabel = "Show in the hex view") {
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    section.name,
                    color = colors.textPrimary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = 12.sp,
                    modifier = Modifier.weight(1f)
                )
                Text(
                    "${formatSize(section.size)}   ${bits(section.entropy)}",
                    color = if (section.is_high_entropy) tint else colors.textSecondary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = 11.sp
                )
            }
            Box(
                Modifier.padding(top = 4.dp).fillMaxWidth().height(3.dp).background(colors.border, RoundedCornerShape(2.dp))
            ) {
                Box(
                    Modifier
                        .fillMaxWidth((section.entropy / 8).toFloat().coerceIn(0f, 1f))
                        .fillMaxHeight()
                        .background(tint, RoundedCornerShape(2.dp))
                )
            }
        }
    }
}

private fun bits(entropy: Double) = String.format(Locale.ROOT, "%.2f", entropy)

@Composable
private fun Hint(text: String) = Text(
    text,
    color = LocalELFTraceColors.current.textSecondary,
    fontSize = 12.sp,
    lineHeight = 17.sp,
    modifier = Modifier.padding(horizontal = 9.dp, vertical = 8.dp)
)
