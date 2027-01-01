package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.core.models.PatchIdea
import io.elftrace.app.core.models.PatchPlan
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.viewmodel.InstructionEditorState

@Composable
internal fun AssembleDialog(
    state: InstructionEditorState,
    onEdit: (String) -> Unit,
    onApply: () -> Unit,
    onHide: () -> Unit
) {
    if (!state.visible) return
    Dialog(onDismissRequest = onHide) {
        val colors = LocalELFTraceColors.current
        BoxWithConstraints {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = colors.surface,
                border = BorderStroke(1.dp, colors.border),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = dialogMaxHeight(maxHeight, fraction = 0.92f, max = 560.dp))
            ) {
                AssembleSheet(state, onEdit, onApply, onHide)
            }
        }
    }
}

/**
 * The text on top, what it does to the code below it, and the reason when it
 * cannot be assembled. Only the middle scrolls, so Patch stays above the keyboard.
 */
@Composable
internal fun AssembleSheet(
    state: InstructionEditorState,
    onEdit: (String) -> Unit,
    onApply: () -> Unit,
    onHide: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 14.dp, bottom = 10.dp)) {
        Column(
            Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Column {
                Text(tr("Assemble"), color = colors.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
                Text(
                    "0x%08X".format(state.address),
                    color = colors.address,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = 11.sp
                )
            }
            val failed = state.preview?.error != null
            OutlinedTextField(
                value = state.text,
                onValueChange = onEdit,
                label = { Text(tr("Instructions or hex bytes")) },
                isError = failed,
                trailingIcon = {
                    if (state.text.isNotEmpty()) {
                        IconButton(onClick = { onEdit("") }) {
                            Icon(Icons.Default.Clear, "Clear", tint = colors.textSecondary, modifier = Modifier.size(18.dp))
                        }
                    }
                },
                maxLines = 4,
                textStyle = TextStyle(fontFamily = LocalCodeFontFamily.current, fontSize = 14.sp),
                keyboardOptions = KeyboardOptions(
                    capitalization = KeyboardCapitalization.None,
                    autoCorrectEnabled = false,
                    keyboardType = KeyboardType.Ascii
                ),
                modifier = Modifier.fillMaxWidth(),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = colors.primary,
                    unfocusedBorderColor = colors.border,
                    errorBorderColor = colors.fault,
                    errorLabelColor = colors.fault,
                    focusedTextColor = colors.textPrimary,
                    unfocusedTextColor = colors.textPrimary,
                    errorTextColor = colors.textPrimary
                )
            )
            Box(Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite }) {
                val plan = state.preview?.plan
                val error = state.preview?.error
                when {
                    error != null -> Text(error, color = colors.fault, fontSize = 12.sp, lineHeight = 16.sp)
                    plan != null -> PlanView(plan)
                    else -> Text(
                        "Separate several instructions with a semicolon.",
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )
                }
            }
        }
        DialogFooter {
            DialogSecondaryButton(label = "Cancel", onClick = onHide)
            Spacer(Modifier.width(8.dp))
            DialogPrimaryButton(
                label = "Patch",
                onClick = onApply,
                enabled = state.canApply,
                loading = state.applying
            )
        }
    }
}

@Composable
private fun PlanView(plan: PatchPlan) {
    val colors = LocalELFTraceColors.current
    Column(
        Modifier
            .fillMaxWidth()
            .background(colors.card, RoundedCornerShape(10.dp))
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        if (plan.replaces.isNotEmpty()) CodeBlock("NOW", plan.replaces, colors.textSecondary)
        // Bytes that decode to nothing are shown as bytes below.
        if (plan.text.isNotEmpty()) CodeBlock("AFTER", plan.text, colors.textPrimary)
        Text(
            plan.bytes.joinToString(" ") { "%02X".format(it and 0xff) },
            color = colors.hexBytes,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.sp,
            lineHeight = 15.sp
        )
        planNotes(plan)?.let { Text(it, color = colors.textSecondary, fontSize = 11.5.sp, lineHeight = 15.sp) }
    }
}

@Composable
private fun CodeBlock(title: String, lines: List<String>, color: Color) {
    Column {
        Eyebrow(title)
        Spacer(Modifier.height(2.dp))
        lines.forEach {
            Text(it, color = color, fontFamily = LocalCodeFontFamily.current, fontSize = 12.5.sp, lineHeight = 17.sp)
        }
    }
}

/** What is easy to miss: other instructions covered, and the filling. */
internal fun planNotes(plan: PatchPlan): String? {
    val notes = buildList {
        if (plan.text.isNotEmpty() && plan.text == plan.replaces) add("This is the code that is there now.")
        if (plan.replaces.size > 1) add("Overwrites ${plan.replaces.size} instructions.")
        if (plan.replaces.isEmpty()) add("There is no code at this address now.")
        if (plan.padding > 0) {
            val bytes = if (plan.padding == 1) "The last byte is" else "The last ${plan.padding} bytes are"
            add("$bytes nop, to fill the space of the old instruction.")
        }
    }
    return notes.joinToString(" ").ifEmpty { null }
}

/** The label of one of the engine's ideas; null for one this version does not know. */
internal fun ideaLabel(kind: String): String? = when (kind) {
    "always" -> "Always"
    "never" -> "Never"
    "invert" -> "Invert"
    "skip" -> "Skip"
    "skip_false" -> "Skip, return 0"
    "skip_true" -> "Skip, return 1"
    else -> null
}

internal fun ideasTitle(ideas: List<PatchIdea>): String =
    if (ideas.any { it.kind == "invert" }) "TAKE THIS BRANCH" else "THIS CALL"

/** The choices for this very instruction, under the four that fit any. */
@Composable
internal fun PatchIdeasBar(
    ideas: List<PatchIdea>,
    onPatch: (PatchIdea, String) -> Unit,
    modifier: Modifier = Modifier
) {
    val known = ideas.mapNotNull { idea -> ideaLabel(idea.kind)?.let { idea to it } }
    if (known.isEmpty()) return
    val colors = LocalELFTraceColors.current
    Column(modifier.fillMaxWidth()) {
        Eyebrow(ideasTitle(ideas))
        Spacer(Modifier.height(6.dp))
        Row(
            Modifier.fillMaxWidth().height(IntrinsicSize.Min),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            known.forEach { (idea, label) ->
                Box(
                    Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .heightIn(min = rowHeight(tall = 48.dp, compact = 36.dp))
                        .clip(RoundedCornerShape(9.dp))
                        .background(colors.card)
                        .clickable(role = Role.Button) { onPatch(idea, label) }
                        .padding(horizontal = 4.dp, vertical = 4.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        tr(label),
                        color = colors.textPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 11.sp,
                        lineHeight = 14.sp,
                        textAlign = TextAlign.Center
                    )
                }
            }
        }
    }
}
