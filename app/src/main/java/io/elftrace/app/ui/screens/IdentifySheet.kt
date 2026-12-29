package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.core.models.IdentifyMatch
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.viewmodel.FunctionIdentifier
import io.elftrace.app.viewmodel.IdentifyPhase
import io.elftrace.app.viewmodel.IdentifyState

/** The library function sheet of the Home tab, in its window. */
@Composable
internal fun IdentifyDialog(state: IdentifyState, identifier: FunctionIdentifier) {
    if (!state.visible) return
    Dialog(onDismissRequest = identifier::hide) {
        val colors = LocalELFTraceColors.current
        BoxWithConstraints {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = colors.surface,
                border = BorderStroke(1.dp, colors.border),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = dialogMaxHeight(maxHeight, fraction = 0.9f, max = 640.dp))
            ) {
                IdentifySheet(
                    state,
                    identifier::toggle,
                    identifier::apply,
                    { identifier.show(state.picked) },
                    identifier::hide
                )
            }
        }
    }
}

@Composable
internal fun IdentifySheet(
    state: IdentifyState,
    onToggle: (String) -> Unit,
    onApply: () -> Unit,
    onRetry: () -> Unit,
    onHide: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
        Text(tr("Library functions"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
        state.picked?.let { Detail("From the signature file ${it.name}") }
        Spacer(Modifier.height(8.dp))
        when (val phase = state.phase) {
            IdentifyPhase.Searching -> Busy(
                if (state.picked == null) "Comparing with the known libraries" else "Comparing with the file"
            )
            IdentifyPhase.Naming -> Busy("Naming ${plural(state.chosen.size, "function")}")
            is IdentifyPhase.Failed -> Status(phase.message, failed = true)
            is IdentifyPhase.Named -> {
                Status("${plural(phase.count, "function")} named")
                Detail("The names are kept for the next time you open this file. A name can be changed in Disasm.")
            }
            IdentifyPhase.Ready -> if (state.matches.isEmpty()) {
                Status(tr("No known functions found"))
                Detail(
                    if (state.considered == 0) {
                        "Every function of this file has a name already."
                    } else {
                        "None of the ${plural(state.considered, "unnamed function")} is in " +
                            if (state.picked == null) {
                                "libc++, OpenSSL, BoringSSL or the Flutter engine as ELFTrace knows them."
                            } else {
                                "that file."
                            }
                    }
                )
            } else {
                Found(state, onToggle, Modifier.weight(1f, fill = false))
            }
        }
        DialogFooter {
            when (state.phase) {
                IdentifyPhase.Ready -> if (state.matches.isEmpty()) {
                    DialogPrimaryButton(label = "Close", onClick = onHide)
                } else {
                    DialogCloseButton(onClick = onHide)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(
                        label = if (state.chosen.isEmpty()) "Name|action" else tr("Name %s", "%,d".format(state.chosen.size)),
                        onClick = onApply,
                        enabled = state.chosen.isNotEmpty()
                    )
                }
                IdentifyPhase.Searching -> DialogSecondaryButton(label = "Cancel", onClick = onHide)
                IdentifyPhase.Naming -> DialogSecondaryButton(label = "Hide", onClick = onHide)
                is IdentifyPhase.Named -> DialogPrimaryButton(label = "Close", onClick = onHide)
                is IdentifyPhase.Failed -> {
                    DialogCloseButton(onClick = onHide)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(label = "Try again", onClick = onRetry)
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun Found(state: IdentifyState, onToggle: (String) -> Unit, modifier: Modifier = Modifier) {
    val colors = LocalELFTraceColors.current
    val field = rememberTextFieldState()
    val query = field.text.toString()
    val rows = remember(state.chosen, query) {
        val text = query.trim()
        if (text.isEmpty()) state.chosen else state.chosen.filter { it.shown.contains(text, ignoreCase = true) }
    }
    Column(modifier) {
        Text(
            "%,d of %,d unnamed functions are known".format(state.matches.size, state.considered),
            color = colors.textPrimary,
            fontSize = 13.sp,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
        )
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for ((library, count) in state.libraries) {
                SelectableChip(
                    label = "${libraryTitle(library)} %,d".format(count),
                    selected = library !in state.without,
                    onClick = { onToggle(library) }
                )
            }
        }
        Spacer(Modifier.height(4.dp))
        FilterField(field, "Filter names")
        Spacer(Modifier.height(6.dp))
        LazyColumn(Modifier.weight(1f, fill = false).fillMaxWidth()) {
            if (rows.isEmpty()) {
                item { Detail(if (state.chosen.isEmpty()) "Choose a library." else "No match for \"${query.trim()}\".") }
            }
            items(rows, key = { it.address }) { MatchRow(it) }
        }
    }
}

@Composable
private fun MatchRow(match: IdentifyMatch) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)) {
        Text(
            match.shown.ifEmpty { match.to },
            color = colors.textPrimary, fontSize = 12.sp, fontFamily = LocalCodeFontFamily.current,
            maxLines = 2, overflow = TextOverflow.Ellipsis
        )
        Row {
            Text(
                "0x%X".format(match.address),
                color = colors.address, fontSize = 11.sp, fontFamily = LocalCodeFontFamily.current
            )
            Spacer(Modifier.width(10.dp))
            Text(reason(match.by), color = colors.textSecondary, fontSize = 11.sp)
        }
    }
}

@Composable
private fun Busy(text: String) {
    val colors = LocalELFTraceColors.current
    Status(text)
    Spacer(Modifier.height(10.dp))
    LinearProgressIndicator(Modifier.fillMaxWidth(), color = colors.primary, trackColor = colors.border)
    Spacer(Modifier.height(10.dp))
}

@Composable
private fun Status(text: String, failed: Boolean = false) {
    val colors = LocalELFTraceColors.current
    Text(
        text,
        color = if (failed) colors.fault else colors.textPrimary,
        fontSize = 13.sp,
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
    )
}

@Composable
private fun Detail(text: String) {
    Text(
        text,
        color = LocalELFTraceColors.current.textSecondary,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        modifier = Modifier.padding(vertical = 6.dp)
    )
}

/** `openssl-arm64` to `OpenSSL`; the user's own libraries keep their file name. */
internal fun libraryTitle(library: String): String = when (library.removeSuffix("-arm64")) {
    "libcxx-ndk" -> "libc++"
    "openssl" -> "OpenSSL"
    "boringssl" -> "BoringSSL"
    "flutter" -> "Flutter"
    "compiler-rt" -> "Compiler"
    else -> library
}

internal fun reason(by: String): String = when (by) {
    "body" -> "same code"
    "calls" -> "called by a known function"
    else -> "same first instructions"
}
