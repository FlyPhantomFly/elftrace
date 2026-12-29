package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import io.elftrace.app.core.PackageInstall.Existing
import io.elftrace.app.core.models.ManifestEdits
import io.elftrace.app.ui.theme.ChoiceChip
import io.elftrace.app.ui.theme.DialogFooter
import io.elftrace.app.ui.theme.DialogPrimaryButton
import io.elftrace.app.ui.theme.DialogSecondaryButton
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.ui.theme.heading
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.ApkRebuilder
import io.elftrace.app.viewmodel.RebuildState

/** Puts the open file back into its app, signs it and hands it to Android. */
@Composable
fun RebuildSheet(rebuilder: ApkRebuilder) {
    val state by rebuilder.state.collectAsState()
    val shown = state ?: return
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { rebuilder.lookAgain() }
    // A stray tap must not throw away a finished app.
    Dialog(
        onDismissRequest = { if (shown.working == null) rebuilder.close() },
        properties = DialogProperties(dismissOnClickOutside = false)
    ) {
        RebuildCard(
            shown, rebuilder::build, rebuilder::install, rebuilder::uninstall, rebuilder::save, rebuilder::close,
            rebuilder::setManifestEdits
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun RebuildCard(
    state: RebuildState,
    onBuild: () -> Unit,
    onInstall: () -> Unit,
    onUninstall: () -> Unit,
    onSave: () -> Unit,
    onClose: () -> Unit,
    onManifestEdits: (ManifestEdits) -> Unit = {}
) {
    val colors = LocalELFTraceColors.current
    val built = state.built
    val idle = state.working == null
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.surface,
        border = BorderStroke(1.dp, colors.border),
        modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
    ) {
        Column(Modifier.padding(start = 18.dp, end = 18.dp, top = 18.dp, bottom = 10.dp)) {
            Text(tr("Rebuild the App"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
            Column(
                Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()).padding(top = 8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(state.origin.source.label, color = colors.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                if (state.origin.changes.isNotBlank()) {
                    Text(
                        state.origin.changes,
                        color = colors.textSecondary,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = SmallText
                    )
                }
                when {
                    built == null -> {
                        Say(
                            if (state.origin.member.isNotEmpty()) {
                                "Puts the file as it is now" +
                                    (if (state.manifestEdits.isEmpty) "" else " and the manifest switches") +
                                    " into a copy of the app and signs the copy with a key kept on this device."
                            } else if (state.origin.needsSigning && state.origin.dexEdits.isEmpty() && state.manifestEdits.isEmpty) {
                                "This package has no signature that holds, so Android does not install it. Rebuild " +
                                    "makes a copy and signs it with a key kept on this device."
                            } else {
                                "Puts your changes into a copy of the app and signs the copy with a key kept on this device."
                            }
                        )
                        Say(
                            "The app gets a new signature. Apps that check their signature may refuse to run, and signing in " +
                                "with a Google account or push messages can stop working."
                        )
                    }
                    state.installed -> Say("Installed. Later changes update it in place.", colors.address)
                    else -> {
                        Say(if (built.files.size == 1) "The app is ready." else "The app is ready: ${built.files.size} parts.", colors.address)
                        if (state.existing == Existing.Other) {
                            Say(
                                "The original is installed, and Android does not replace it with a copy that has another " +
                                    "signature. Uninstall it first. That deletes its data on this device; a copy of the " +
                                    "rebuilt app is saved to Downloads before.",
                                colors.annotation
                            )
                        }
                    }
                }
                state.savedTo?.let { Say("Saved to $it") }
                state.error?.let { Say(it, colors.fault) }
                state.working?.let { step ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp, color = colors.primary)
                        Spacer(Modifier.width(8.dp))
                        Say(step)
                    }
                }
                if (built != null && idle) {
                    DialogSecondaryButton("Save to Downloads", onSave, Modifier.fillMaxWidth())
                }
                ManifestSwitches(state, idle, onManifestEdits)
            }
            DialogFooter {
                DialogSecondaryButton(if (idle) "Close" else "Cancel", onClose)
                Spacer(Modifier.width(8.dp))
                when {
                    built == null -> DialogPrimaryButton("Rebuild", onBuild, enabled = idle && state.manifestReady && state.canRebuild)
                    state.installed -> Unit
                    state.existing == Existing.Other -> DialogPrimaryButton("Uninstall Original", onUninstall, enabled = idle)
                    else -> DialogPrimaryButton("Install", onInstall, enabled = idle)
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ManifestSwitches(
    state: RebuildState,
    idle: Boolean,
    onManifestEdits: (ManifestEdits) -> Unit
) {
    val colors = LocalELFTraceColors.current
    val edits = state.manifestEdits
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(tr("Manifest switches"), color = colors.textPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.Medium)
        SwitchRow(
            title = "Debuggable",
            detail = "android:debuggable: On lets adb run-as and debuggers attach.",
            value = edits.debuggable,
            idle = idle
        ) { onManifestEdits(edits.copy(debuggable = it)) }
        SwitchRow(
            title = "Cleartext traffic",
            detail = "Allows plain HTTP (manifest flag, and base-config when the app has a network security config).",
            value = edits.cleartext,
            idle = idle
        ) { onManifestEdits(edits.copy(cleartext = it)) }
        SwitchRow(
            title = "Exported components",
            detail = "android:exported on activities, services, receivers and providers in every APK part.",
            value = edits.exported,
            trueLabel = "Export all",
            falseLabel = "Unexport all",
            idle = idle
        ) { onManifestEdits(edits.copy(exported = it)) }
        SwitchRow(
            title = "Trust user certificates",
            detail = "Trusts user-installed CA certificates alongside system CAs; adds a network security config if needed.",
            value = edits.trustUserCerts,
            idle = idle
        ) { onManifestEdits(edits.copy(trustUserCerts = it)) }

        if (!edits.isEmpty) {
            Surface(
                shape = RoundedCornerShape(8.dp),
                color = colors.card,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(tr("Difference before rebuild"), color = colors.address, fontSize = 11.sp, fontWeight = FontWeight.Medium)
                    if (state.manifestDiff.loading) {
                        LinearProgressIndicator(
                            Modifier.fillMaxWidth(),
                            color = colors.primary,
                            trackColor = colors.border
                        )
                        Say("Checking difference...")
                    } else {
                        state.manifestDiff.error?.let { Say(it, colors.fault) }
                        val shown = state.manifestDiff.value
                        if (shown != null && shown.lines.isEmpty() && state.manifestDiff.error == null) {
                            Say("No differences: the app already has these settings.")
                        }
                        if (shown != null && shown.lines.isNotEmpty()) {
                            SelectionContainer {
                                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    shown.lines.forEach { line ->
                                        Text(
                                            line,
                                            color = colors.textPrimary,
                                            fontFamily = LocalCodeFontFamily.current,
                                            fontSize = SmallText,
                                            lineHeight = 14.sp
                                        )
                                    }
                                }
                            }
                        }
                        shown?.notes?.forEach { note -> Say(note, colors.annotation) }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SwitchRow(
    title: String,
    detail: String,
    value: Boolean?,
    trueLabel: String = "On",
    falseLabel: String = "Off",
    idle: Boolean,
    onChange: (Boolean?) -> Unit
) {
    val colors = LocalELFTraceColors.current
    Column {
        Text(tr(title), color = colors.textPrimary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
        Text(detail, color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.sp)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.padding(top = 4.dp)) {
            ChoiceChip("Keep", value == null, { if (idle) onChange(null) })
            ChoiceChip(trueLabel, value == true, { if (idle) onChange(true) })
            ChoiceChip(falseLabel, value == false, { if (idle) onChange(false) })
        }
    }
}

@Composable
private fun Say(text: String, color: Color = LocalELFTraceColors.current.textSecondary) =
    Text(text, color = color, fontSize = 12.sp, lineHeight = 17.sp)
