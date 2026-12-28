package io.elftrace.app.ui.screens

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.google.gson.Gson
import io.elftrace.app.core.models.LoadedPlugin
import io.elftrace.app.core.models.PluginFinding
import io.elftrace.app.core.models.PluginManifest
import io.elftrace.app.core.models.PluginPatch
import io.elftrace.app.core.models.PluginRule
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.viewmodel.ELFTraceViewModel

@Composable
fun PluginsScreen(viewModel: ELFTraceViewModel) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val plugins by viewModel.plugins.collectAsState()
    val isRunning by viewModel.isRunningPlugins.collectAsState()
    val bridge by viewModel.bridge.collectAsState()
    val loadErrors by viewModel.builtInLoadErrors.collectAsState()

    val expandedPluginId by viewModel.expandedPluginId.collectAsState()
    var showAddDialog by remember { mutableStateOf(false) }
    var ruleType by remember { mutableStateOf("symbol") }
    var rulePattern by remember { mutableStateOf("") }
    var rulePatch by remember { mutableStateOf("none") }
    // Set when Patch All is pressed on a plugin whose patches deserve a
    // confirmation (generic symbol names could match benign functions).
    var confirmPatchAllFor by remember { mutableStateOf<LoadedPlugin?>(null) }
    var showEditor by remember { mutableStateOf(false) }
    var showRadar by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.bg)
            .padding(horizontal = 12.dp, vertical = 6.dp)
    ) {
        // With large text the count goes under the title instead of being squeezed.
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            itemVerticalAlignment = Alignment.CenterVertically
        ) {
            Eyebrow("PLUGINS & RECIPES")
            val totalFindings = plugins.sumOf { it.lastReport?.total_findings ?: 0 }
            MetaChip(
                tr(if (totalFindings == 1) "%s FINDING" else "%s FINDINGS", "%,d".format(totalFindings)),
                tone = if (totalFindings > 0) MetaTone.Annotation else MetaTone.Muted
            )
        }
        Spacer(Modifier.height(6.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                modifier = Modifier.weight(1f).horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                // Paste a shared plugin bundle (one object, an array or
                // blank-line separated objects) into the plugin list.
                OutlinedButton(
                    onClick = {
                        val clipboard = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE)
                            as android.content.ClipboardManager
                        val text = clipboard.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()
                        val imported = io.elftrace.app.core.PluginBundle.split(text.orEmpty())
                            .count { viewModel.importPluginJson(it).isSuccess }
                        Toast.makeText(
                            context,
                            if (imported > 0) "Imported $imported plugin(s)" else "Clipboard has no plugin JSON",
                            Toast.LENGTH_SHORT
                        ).show()
                    },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.height(scaledHeight(32.dp))
                ) {
                    Icon(Icons.Default.ContentPaste, contentDescription = null, tint = colors.textSecondary, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(tr("Import"), fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                }
                OutlinedButton(
                    onClick = { showEditor = true },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.height(scaledHeight(32.dp))
                ) {
                    Icon(Icons.Default.Code, contentDescription = null, tint = colors.annotation, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(tr("Script"), fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                }
                OutlinedButton(
                    onClick = { showAddDialog = true },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.height(scaledHeight(32.dp))
                ) {
                    Icon(Icons.Default.Add, contentDescription = null, tint = colors.primary, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(tr("Rule"), fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                }
                // Share user plugins as JSON text: the same format the import
                // accepts, so a script can travel between devices by clipboard.
                OutlinedButton(
                    onClick = {
                        val shareable = plugins.filterNot { it.isBuiltIn }
                        if (shareable.isEmpty()) {
                            Toast.makeText(context, "No custom plugins to share", Toast.LENGTH_SHORT).show()
                        } else {
                            val text = io.elftrace.app.core.PluginBundle.join(shareable.map { it.rawJson })
                            io.elftrace.app.core.Clipboard.copy(context, text, "ELFTrace plugins")
                        }
                    },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.height(scaledHeight(32.dp))
                ) {
                    Icon(Icons.Default.IosShare, contentDescription = null, tint = colors.textSecondary, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(tr("Share"), fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                }
                // Anti-analysis radar: one aggregate score over the security
                // findings, so a packed/root-checked library is obvious at a glance.
                OutlinedButton(
                    onClick = { showRadar = true },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.height(scaledHeight(32.dp))
                ) {
                    Icon(Icons.Default.Security, contentDescription = null, tint = colors.address, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(tr("Radar"), fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                }
            }
            Spacer(Modifier.width(8.dp))
            // One labelled button instead of a bare ▶ icon: the action names
            // itself, and its tint carries the only accent in the header.
            // Pinned outside the scrolling action row so it is always visible.
            val runEnabled = bridge != null
            Button(
                enabled = runEnabled,
                onClick = {
                    if (isRunning) viewModel.cancelPlugins() else viewModel.runAllEnabledPlugins()
                },
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.buttonColors(
                    // A 14% wash of the accent over the page: it reads as the
                    // action without a solid fill competing with the heading.
                    containerColor = colors.primary.copy(alpha = 0.14f),
                    contentColor = colors.primary,
                    disabledContainerColor = colors.card,
                    disabledContentColor = colors.textSecondary
                ),
                modifier = Modifier.height(scaledHeight(32.dp))
            ) {
                if (isRunning) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(14.dp),
                        strokeWidth = 2.dp,
                        color = colors.textSecondary
                    )
                } else {
                    Icon(Icons.Default.PlayArrow, contentDescription = null, modifier = Modifier.size(15.dp))
                }
                Spacer(Modifier.width(4.dp))
                Text(tr(if (isRunning) "Stop" else "Scan All"), fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold)
            }
        }

        Spacer(Modifier.height(8.dp))

        if (loadErrors.isNotEmpty()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = colors.surface),
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, RedAccent),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(
                        text = "${loadErrors.size} built-in plugin${if (loadErrors.size == 1) "" else "s"} failed to load",
                        color = RedAccent,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(Modifier.height(3.dp))
                    loadErrors.forEach { err ->
                        Text(
                            text = err,
                            color = colors.textSecondary,
                            fontSize = 11.sp,
                            fontFamily = LocalCodeFontFamily.current,
                            modifier = Modifier.padding(vertical = 1.dp)
                        )
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
        }

        if (bridge == null) {
            Card(
                colors = CardDefaults.cardColors(containerColor = colors.surface),
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, colors.border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = "Load a .so or APK in the Files tab to run plugins.",
                    color = colors.textSecondary,
                    fontSize = 13.sp,
                    modifier = Modifier.padding(14.dp)
                )
            }
            Spacer(Modifier.height(8.dp))
        }

        val pluginCard: @Composable (LoadedPlugin) -> Unit = { plugin ->
            PluginCard(
                plugin = plugin,
                isExpanded = expandedPluginId == plugin.manifest.id,
                onToggleExpand = {
                    val willExpand = expandedPluginId != plugin.manifest.id
                    viewModel.expandedPluginId.value = if (willExpand) plugin.manifest.id else null
                    // Expanding scans this plugin, and also runs every other
                    // script once when findings are shown for the first time,
                    // so a finding list never hides another plugin's hits.
                    if (willExpand && bridge != null) {
                        if (plugin.lastReport == null) {
                            viewModel.runPlugin(plugin.manifest.id)
                        }
                        if (plugins.none { it.lastReport != null }) {
                            viewModel.runAllEnabledPlugins()
                        }
                    }
                },
                onRemove = { viewModel.removePlugin(plugin.manifest.id) },
                onJumpToAddress = { addr, sym, ruleType ->
                    val isData = ruleType == "string" ||
                        ruleType == "str" ||
                        ruleType == "byte_pattern" ||
                        ruleType == "bytes"
                    viewModel.selectFunction(addr, sym ?: "0x${addr.toString(16)}")
                    if (isData) {
                        // String/byte findings are data in .rodata; disassembling
                        // them yields garbage, so position the Hex view at the hit.
                        viewModel.loadHexDump(addr)
                        viewModel.codeSubTab.value = 3
                    } else {
                        viewModel.codeSubTab.value = 0
                    }
                    viewModel.showCode()
                },
                onApplyPatch = { finding ->
                    val patch = finding.patch ?: return@PluginCard
                    viewModel.applyPluginPatch(finding.address, patch) { res ->
                        val msg = if (res.success) {
                            "Patched 0x${res.address.toString(16)} (${res.patch_type})"
                        } else {
                            "Patch failed: ${res.error}"
                        }
                        Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                    }
                },
                onPatchAll = {
                    if (plugin.manifest.id == "builtin-iap-license") {
                        // Its rules match generic names (isPremium, etc.),
                        // so batch-patching deserves one confirmation.
                        confirmPatchAllFor = plugin
                    } else {
                        val patchable = plugin.lastReport?.findings?.filter { it.patch != null } ?: emptyList()
                        if (patchable.isEmpty()) {
                            Toast.makeText(context, "No patchable findings", Toast.LENGTH_SHORT).show()
                        } else {
                            viewModel.applyAllPluginPatches(patchable) { applied, skipped ->
                                Toast.makeText(
                                    context,
                                    "Patched " + applied + (if (skipped > 0) ", skipped " + skipped else ""),
                                    Toast.LENGTH_SHORT
                                ).show()
                            }
                        }
                    }
                }
            )
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            state = viewModel.pluginsListState,
            flingBehavior = rememberMomentumFlingBehavior(),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            items(
                items = plugins,
                key = { it.manifest.id }
            ) { plugin -> pluginCard(plugin) }
        }
    }

    if (confirmPatchAllFor != null) {
        val target = confirmPatchAllFor!!
        Dialog(onDismissRequest = { confirmPatchAllFor = null }) {
            Surface(
                shape = RoundedCornerShape(18.dp),
                color = colors.surface,
                border = BorderStroke(1.dp, colors.border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = tr("Patch All in %s?", target.manifest.name),
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.textPrimary
                    )
                    Text(
                        text = "These rules match generic symbol names that benign functions can also define. Review each finding, or apply all patches now?",
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )
                    DialogFooter {
                        DialogSecondaryButton(label = "Cancel", onClick = { confirmPatchAllFor = null })
                        Spacer(Modifier.width(8.dp))
                        DialogPrimaryButton(label = "Patch All", onClick = {
                            confirmPatchAllFor = null
                            val patchable = target.lastReport?.findings?.filter { it.patch != null } ?: emptyList()
                            if (patchable.isEmpty()) {
                                Toast.makeText(context, "No patchable findings", Toast.LENGTH_SHORT).show()
                            } else {
                                viewModel.applyAllPluginPatches(patchable) { applied, skipped ->
                                    Toast.makeText(
                                        context,
                                        "Patched " + applied + (if (skipped > 0) ", skipped " + skipped else ""),
                                        Toast.LENGTH_SHORT
                                    ).show()
                                }
                            }
                        })
                    }
                }
            }
        }
    }

    if (showEditor) {
        RhaiEditorDialog(
            viewModel = viewModel,
            onClose = { showEditor = false }
        )
    }

    if (showAddDialog) {
        Dialog(onDismissRequest = { showAddDialog = false }) {
            Surface(
                shape = RoundedCornerShape(18.dp),
                color = colors.surface,
                border = BorderStroke(1.dp, colors.border),
                modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
            ) {
                Column(
                    modifier = Modifier
                        .padding(horizontal = 16.dp, vertical = 14.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = tr("Quick Custom Rule"),
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.textPrimary
                    )

                    Text(tr("Type"), color = colors.textSecondary, fontSize = 11.5.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("symbol" to "Symbol", "string" to "String", "byte_pattern" to "Bytes").forEach { (key, label) ->
                            SelectableChip(
                                label = label,
                                selected = ruleType == key,
                                onClick = { ruleType = key }
                            )
                        }
                    }

                    OutlinedTextField(
                        value = rulePattern,
                        onValueChange = { rulePattern = it },
                        label = { Text(tr("Pattern"), fontSize = 12.sp) },
                        placeholder = {
                            val hint = when (ruleType) {
                                "byte_pattern" -> "FD 7B BF A9 ?? ?? ?? 94"
                                "string" -> "https://api."
                                else -> "isVip"
                            }
                            Text(hint, fontSize = 12.sp)
                        },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    Text(tr("Optional Patch"), color = colors.textSecondary, fontSize = 11.5.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("none" to "None", "ret_true" to "True", "ret_false" to "False", "nop" to "NOP").forEach { (key, label) ->
                            SelectableChip(
                                label = label,
                                selected = rulePatch == key,
                                onClick = { rulePatch = key }
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.End
                    ) {
                        DialogSecondaryButton(label = "Cancel", onClick = { showAddDialog = false })
                        Spacer(Modifier.width(8.dp))
                        DialogPrimaryButton(
                            label = "Add",
                            enabled = rulePattern.isNotBlank(),
                            onClick = {
                                val pat = rulePattern.trim()
                                val patchObj = if (rulePatch ==
                                    "none"
                                ) {
                                    null
                                } else {
                                    PluginPatch(mode = "quick", value = rulePatch, offset = 0)
                                }
                                val manifest = PluginManifest(
                                    id = "custom-${System.currentTimeMillis()}",
                                    name = pat,
                                    version = "1.0",
                                    author = "User",
                                    description = "Custom $ruleType search",
                                    rules = listOf(
                                        PluginRule(
                                            name = pat,
                                            type = ruleType,
                                            pattern = pat,
                                            severity = "HIGH",
                                            description = "Custom $ruleType match",
                                            patch = patchObj
                                        )
                                    )
                                )
                                val json = Gson().toJson(manifest)
                                viewModel.importPluginJson(json).onSuccess {
                                    if (bridge != null) {
                                        viewModel.runPlugin(manifest.id)
                                    }
                                    viewModel.expandedPluginId.value = manifest.id
                                    rulePattern = ""
                                    rulePatch = "none"
                                    showAddDialog = false
                                }
                            }
                        )
                    }
                }
            }
        }
    }

    if (showRadar) {
        RadarSheet(viewModel, onDismiss = { showRadar = false })
    }
}

/** Deleting a plugin cannot be undone, so the card asks first. */
@Composable
private fun RemovePluginDialog(name: String, onCancel: () -> Unit, onDelete: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Dialog(onDismissRequest = onCancel) {
        Surface(
            shape = RoundedCornerShape(18.dp),
            color = colors.surface,
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = tr("Are you sure you want to delete %s?", name),
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.textPrimary
                )
                DialogFooter {
                    DialogSecondaryButton(label = "Cancel", onClick = onCancel)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(label = "Delete", onClick = onDelete)
                }
            }
        }
    }
}

@Composable
internal fun PluginCard(
    plugin: LoadedPlugin,
    isExpanded: Boolean,
    onToggleExpand: () -> Unit,
    onRemove: () -> Unit,
    onJumpToAddress: (Long, String?, String) -> Unit,
    onApplyPatch: (PluginFinding) -> Unit,
    onPatchAll: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    val report = plugin.lastReport
    val patchable = report?.findings?.count { it.patch != null } ?: 0
    val shownName = plugin.manifest.name.removePrefix("Custom: ")
    var confirmRemove by rememberSaveable(plugin.manifest.id) { mutableStateOf(false) }

    if (confirmRemove) {
        RemovePluginDialog(
            name = shownName,
            onCancel = { confirmRemove = false },
            onDelete = {
                confirmRemove = false
                onRemove()
            }
        )
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = colors.surface),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onToggleExpand() },
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = shownName,
                        color = colors.textPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp
                    )
                    if (plugin.manifest.description.isNotEmpty()) {
                        Text(
                            text = plugin.manifest.description,
                            color = colors.textSecondary,
                            fontSize = 11.sp,
                            lineHeight = 14.sp,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            letterSpacing = 0.1.sp
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        FlowRow(
                            modifier = Modifier.weight(1f),
                            horizontalArrangement = Arrangement.spacedBy(5.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            if (!plugin.manifest.script.isNullOrBlank()) {
                                MetaChip("RHAI", tone = MetaTone.Action)
                            }
                            if (!plugin.isBuiltIn) {
                                MetaChip("CUSTOM", tone = MetaTone.Muted)
                            }
                            if (plugin.manifest.rules.isNotEmpty()) {
                                MetaChip(
                                    tr(if (plugin.manifest.rules.size == 1) "%s RULE" else "%s RULES", "%,d".format(plugin.manifest.rules.size)),
                                    tone = MetaTone.Muted
                                )
                            }
                            if (report != null) {
                                if (report.error != null) {
                                    MetaChip("ERROR", tone = MetaTone.Muted)
                                }
                                if (report.error == null || report.total_findings > 0) {
                                    MetaChip(
                                        tr(if (report.total_findings == 1) "%s MATCH" else "%s MATCHES", "%,d".format(report.total_findings)),
                                        tone = if (report.total_findings > 0) MetaTone.Annotation else MetaTone.Muted
                                    )
                                }
                                if (report.truncated) {
                                    MetaChip("CAPPED")
                                }
                            }
                        }
                        if (patchable > 0) {
                            Spacer(Modifier.width(8.dp))
                            // Same fill and on-colour rule as the Patch All button
                            // in the XREF dialog, so one action has one colour.
                            val patchAllContent =
                                if (colors.primary.luminance() > 0.25f) colors.bg else Color.White
                            Surface(
                                color = colors.primary,
                                shape = RoundedCornerShape(8.dp),
                                modifier = Modifier
                                    .heightIn(min = 26.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .clickable { onPatchAll() }
                            ) {
                                Box(
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        tr("Patch All"),
                                        color = patchAllContent,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 11.sp,
                                        letterSpacing = 0.2.sp,
                                        maxLines = 1
                                    )
                                }
                            }
                        }
                    }
                }

                if (!plugin.isBuiltIn) {
                    IconButton(
                        onClick = { confirmRemove = true },
                        modifier = Modifier
                            .padding(start = 2.dp)
                            .size(36.dp)
                    ) {
                        Icon(
                            Icons.Default.Delete,
                            contentDescription = "Remove custom plugin",
                            tint = RedAccent,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                }
            }

            if (isExpanded && report != null) {
                Spacer(Modifier.height(8.dp))
                HorizontalDivider(color = colors.border)
                Spacer(Modifier.height(8.dp))

                // Batch-apply action lives as a small chip in the card header;
                // nothing shown here when no finding carries a patch.

                if (report.error != null) {
                    Text(
                        text = report.error,
                        color = RedAccent,
                        fontSize = 12.sp
                    )
                }
                // A bad rule or a script that stopped halfway leaves what the
                // others found, so both can be there.
                if (report.findings.isEmpty()) {
                    if (report.error == null) {
                        Text(
                            text = "No matches found for this plugin.",
                            color = colors.textSecondary,
                            fontSize = 12.sp
                        )
                    }
                } else {
                    if (report.truncated) {
                        Surface(
                            color = colors.card,
                            shape = RoundedCornerShape(6.dp),
                            border = BorderStroke(1.dp, colors.annotation.copy(alpha = 0.5f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = "Results capped at ${report.total_findings} — more matches exist and were not shown.",
                                color = colors.annotation,
                                fontSize = 11.sp,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp)
                            )
                        }
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        report.findings.forEach { finding ->
                            PluginFindingRow(
                                finding = finding,
                                onJump = { onJumpToAddress(finding.address, finding.symbol_name, finding.rule_type) },
                                onPatch = { onApplyPatch(finding) }
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PluginFindingRow(
    finding: PluginFinding,
    onJump: () -> Unit,
    onPatch: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    val sevColor = when (finding.severity.lowercase()) {
        "high" -> RedAccent
        "medium" -> colors.annotation
        else -> GreenAccent
    }

    Surface(
        color = colors.card,
        shape = RoundedCornerShape(8.dp),
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 10.dp)
            .clip(RoundedCornerShape(8.dp))
            .clickable { onJump() }
    ) {
        Column(modifier = Modifier.padding(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = finding.rule_name,
                    color = colors.textPrimary,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 12.5.sp,
                    modifier = Modifier.weight(1f)
                )
                Text(
                    text = finding.severity.uppercase(),
                    color = sevColor,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold
                )
            }
            Spacer(Modifier.height(2.dp))
            val addrHex = "0x${finding.address.toString(16)}"
            val matched = !(finding.matched_value.equals(addrHex, ignoreCase = true) || finding.matched_value.isBlank())
            Text(
                text = buildAnnotatedString {
                    withStyle(SpanStyle(color = colors.address)) { append(addrHex) }
                    if (matched) {
                        withStyle(SpanStyle(color = colors.textSecondary)) { append(" • ${finding.matched_value}") }
                    }
                },
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 11.sp,
                maxLines = 2
            )
            if (!finding.symbol_name.isNullOrEmpty() && finding.symbol_name != finding.matched_value) {
                Text(
                    text = tr("Symbol: %s", finding.symbol_name),
                    color = colors.textSecondary,
                    fontSize = 11.sp,
                    maxLines = 1
                )
            }
            if (finding.description.isNotEmpty()) {
                Text(
                    text = finding.description,
                    color = colors.textSecondary,
                    fontSize = 11.sp
                )
            }
            if (finding.patch != null && finding.address != 0L) {
                // The whole card jumps to the function, so the bottom row is the
                // patch kind as a metadata tag plus the one action, right-aligned
                // under Patch All.
                Spacer(Modifier.height(6.dp))
                val patchKind = when (finding.patch.value.lowercase()) {
                    "ret_true", "return_true", "true" -> "TRUE"
                    "ret_false", "return_false", "false" -> "FALSE"
                    "ret_void", "return_void", "void" -> "VOID"
                    "nop" -> "NOP"
                    else -> finding.patch.value.uppercase().takeIf { it.isNotBlank() }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = if (patchKind == null) Arrangement.End else Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (patchKind != null) {
                        MetaChip(patchKind, tone = MetaTone.Muted)
                    }
                    Button(
                        onClick = onPatch,
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.primary,
                            contentColor = if (colors.primary.luminance() > 0.25f) colors.bg else Color.White
                        ),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                        modifier = Modifier.height(scaledHeight(32.dp))
                    ) {
                        Text(tr("Patch"), fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}

private data class RhaiTemplate(val title: String, val description: String, val script: String)

private val RHAI_TEMPLATES = listOf(
    RhaiTemplate(
        "Starter",
        "Report each symbol matching a name you type",
        """let syms = find_symbols("your_symbol");
for s in syms {
  report("My Finding", s.address, "MEDIUM", "Matched " + s.name);
}"""
    ),
    RhaiTemplate(
        "String hunt",
        "Report every string containing a keyword",
        """let hits = find_strings("keyword");
for h in hits {
  report("String Hit", h.address, "INFO", h.value);
}"""
    ),
    RhaiTemplate(
        "Callers of a function",
        "Trace who calls an import, optionally patch",
        """let syms = find_symbols("target_function");
for s in syms {
  let xrefs = get_xrefs(s.address);
  for x in xrefs {
    report_patch("Caller of " + s.name, x.from, "HIGH", x.instruction, "quick", "nop");
  }
}"""
    ),
    RhaiTemplate(
        "Instruction pattern",
        "Disassemble a function and match a mnemonic",
        """let syms = find_symbols("JNI_OnLoad");
for s in syms {
  let insns = disasm(s.address, 128);
  for ins in insns {
    if ins.mnemonic == "svc" || ins.mnemonic == "syscall" {
      report("Direct Syscall", ins.address, "HIGH", ins.mnemonic + " " + ins.op_str);
    }
  }
}"""
    )
)

@Composable
private fun RhaiEditorDialog(
    viewModel: ELFTraceViewModel,
    onClose: () -> Unit
) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val script = rememberTextFieldState(RHAI_TEMPLATES[0].script, initialSelection = TextRange.Zero)
    var template by rememberSaveable { mutableStateOf(RHAI_TEMPLATES[0].title) }
    var autoRun by rememberSaveable { mutableStateOf(true) }

    Dialog(
        onDismissRequest = onClose,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)
    ) {
        Surface(
            shape = RoundedCornerShape(18.dp),
            color = colors.surface,
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier
                .widthIn(max = WideDialogMax)
                .fillMaxWidth()
                .heightIn(max = dialogMaxHeight(LocalConfiguration.current.screenHeightDp.dp))
                .padding(16.dp)
                .navigationBarsPadding()
                .imePadding()
        ) {
            Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
                Text(
                    text = tr("Rhai Editor"),
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.textPrimary,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = "Write a script, save it as a plugin, run it against the loaded binary.",
                    color = colors.textSecondary,
                    fontSize = 11.sp,
                    lineHeight = 14.sp,
                    modifier = Modifier.padding(top = 2.dp, bottom = 8.dp)
                )

                // Template picker
                LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(RHAI_TEMPLATES.size) { idx ->
                        val t = RHAI_TEMPLATES[idx]
                        SelectableChip(
                            label = t.title,
                            selected = template == t.title,
                            onClick = {
                                template = t.title
                                script.edit {
                                    replace(0, length, t.script)
                                    placeCursorBeforeCharAt(0)
                                }
                            }
                        )
                    }
                }
                Text(
                    text = RHAI_TEMPLATES.first { it.title == template }.description,
                    color = colors.textSecondary,
                    fontSize = 11.sp,
                    modifier = Modifier.padding(top = 4.dp, bottom = 6.dp)
                )

                // Script editor: plain scrollable text field, mono font.
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = colors.bg,
                    border = BorderStroke(1.dp, colors.border),
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                ) {
                    BasicTextField(
                        state = script,
                        cursorBrush = SolidColor(colors.primary),
                        scrollState = rememberScrollState(),
                        textStyle = androidx.compose.material3.LocalTextStyle.current.copy(
                            fontFamily = LocalCodeFontFamily.current,
                            fontSize = 12.sp,
                            lineHeight = 17.sp,
                            color = colors.textPrimary
                        ),
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(10.dp)
                    )
                }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "${script.text.length} chars",
                        color = colors.textSecondary,
                        fontSize = 11.sp,
                        modifier = Modifier.weight(1f)
                    )
                    DialogCloseButton(onClick = onClose)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(
                        label = "Save & Run",
                        onClick = {
                            val manifest = viewModel.importPluginJson(script.text.trim().toString()).getOrNull()
                            if (manifest == null) {
                                Toast.makeText(context, "Empty script — nothing to save", Toast.LENGTH_SHORT).show()
                            } else {
                                Toast.makeText(context, "Saved as \"${manifest.name}\"", Toast.LENGTH_SHORT).show()
                                if (autoRun) viewModel.runPlugin(manifest.id)
                                onClose()
                            }
                        }
                    )
                }
            }
        }
    }
}
