package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.core.models.DexCode
import io.elftrace.app.core.models.DexEdit
import io.elftrace.app.core.models.DexInstruction
import io.elftrace.app.ui.theme.ChoiceChip
import io.elftrace.app.ui.theme.DialogFooter
import io.elftrace.app.ui.theme.DialogPrimaryButton
import io.elftrace.app.ui.theme.DialogSecondaryButton
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.EditDraft

/** What a method's bytecode offers to change. */
private enum class EditKind(val label: String) { Return("Return"), Constant("Constant"), Branch("Condition") }

/** Instructions that load a constant [DexEdit] can replace. */
internal fun constants(code: DexCode): List<DexInstruction> =
    code.instructions.filter { it.mnemonic.startsWith("const") && !it.mnemonic.startsWith("const-class") && it.mnemonic != "const-method-handle" && it.mnemonic != "const-method-type" }

/** The `if-*` instructions a [DexEdit] can turn round. */
internal fun branches(code: DexCode): List<DexInstruction> = code.instructions.filter { it.mnemonic.startsWith("if-") }

/** The constant an instruction loads, as the user would type a new one. */
internal fun loadedValue(instruction: DexInstruction): String {
    val value = instruction.operands.substringAfter(", ", "")
    return if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) value.substring(1, value.length - 1) else value
}

/**
 * Pick a change to the method on screen: return a fixed value at once,
 * replace one of its constants, or turn one of its conditions round. The
 * engine checks the value and shows what changes before anything is kept.
 */
@Composable
internal fun ChangeMethodDialog(code: DexCode, onPreview: (DexEdit) -> Unit, onDismiss: () -> Unit) {
    Dialog(onDismiss) { ChangeMethodSheet(code, onPreview, onDismiss) }
}

/** The content of [ChangeMethodDialog]. */
@Composable
internal fun ChangeMethodSheet(code: DexCode, onPreview: (DexEdit) -> Unit, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val returns = code.signature.substringAfterLast(')')
    val consts = constants(code)
    val ifs = branches(code)
    var kind by rememberSaveable { mutableStateOf(EditKind.Return) }
    var value by rememberSaveable {
        mutableStateOf(
            when (returns) {
                "Z" -> "true"
                "V" -> ""
                "I", "J", "S", "B", "C" -> "0"
                "F", "D" -> "0.0"
                else -> "null"
            }
        )
    }
    var picked by rememberSaveable { mutableStateOf<Int?>(null) }
    fun edit(kind: String, at: Int? = null, value: String? = null) =
        DexEdit(code.dex, code.descriptor, code.name, code.signature, kind, at, value)
    run {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surface,
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
        ) {
            Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp)) {
                Text(tr("Change %s", code.name), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    EditKind.entries.forEach { k ->
                        val available = when (k) {
                            EditKind.Return -> true
                            EditKind.Constant -> consts.isNotEmpty()
                            EditKind.Branch -> ifs.isNotEmpty()
                        }
                        if (available) ChoiceChip(k.label, kind == k, { kind = k; picked = null })
                    }
                }
                Spacer(Modifier.height(10.dp))
                val fieldColors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = colors.primary,
                    unfocusedBorderColor = colors.border,
                    focusedTextColor = colors.textPrimary,
                    unfocusedTextColor = colors.textPrimary
                )
                when (kind) {
                    EditKind.Return -> {
                        Say(
                            when (returns) {
                                "V" -> "The method returns at once and does nothing."
                                "Z" -> "The method returns this at once, whatever it is given."
                                "I", "J", "S", "B", "C", "F", "D" -> "The method returns this number at once."
                                else -> "The method returns null at once. A method that returns an object can only return null."
                            }
                        )
                        if (returns == "Z") {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.padding(top = 8.dp)) {
                                ChoiceChip("true", value == "true", { value = "true" })
                                ChoiceChip("false", value == "false", { value = "false" })
                            }
                        } else if (returns in setOf("I", "J", "S", "B", "C", "F", "D")) {
                            OutlinedTextField(
                                value = value,
                                onValueChange = { value = it.take(40) },
                                label = { Text(tr("Value")) },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                                colors = fieldColors
                            )
                        }
                    }
                    EditKind.Constant -> {
                        Say("Pick the constant, then type the new one. It must fit the same instruction; a text must be one the app already has.")
                        consts.forEach { instruction ->
                            InstructionChoice(instruction, picked == instruction.offset) {
                                picked = instruction.offset
                                value = loadedValue(instruction)
                            }
                        }
                        if (picked != null) {
                            OutlinedTextField(
                                value = value,
                                onValueChange = { value = it.take(4000) },
                                label = { Text(tr("New value")) },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                                colors = fieldColors
                            )
                        }
                    }
                    EditKind.Branch -> {
                        Say("Pick the condition to turn round: where it jumped, it goes on, and the other way about.")
                        ifs.forEach { instruction ->
                            InstructionChoice(instruction, picked == instruction.offset) { picked = instruction.offset }
                        }
                    }
                }
                DialogFooter {
                    DialogSecondaryButton("Cancel", onClick = onDismiss)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(
                        "Preview",
                        enabled = kind == EditKind.Return || picked != null,
                        onClick = {
                            onPreview(
                                when (kind) {
                                    EditKind.Return -> edit("return", value = value.trim())
                                    EditKind.Constant -> edit("constant", picked, value)
                                    EditKind.Branch -> edit("branch", picked)
                                }
                            )
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun Say(text: String) {
    Text(text, color = LocalELFTraceColors.current.textSecondary, fontSize = 12.sp, lineHeight = 16.sp)
}

@Composable
private fun InstructionChoice(instruction: DexInstruction, selected: Boolean, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    FlatRow(selected = selected, onClick = onClick, onClickLabel = "Choose", dense = true) {
        Text(
            "%04x  %s  %s".format(instruction.offset, instruction.mnemonic, instruction.operands),
            color = colors.textPrimary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.5.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/** What an edit changes, before it is kept. */
@Composable
internal fun EditPreviewDialog(draft: EditDraft, onKeep: () -> Unit, onCancel: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Dialog(onCancel) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surface,
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
        ) {
            Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp)) {
                Text(draft.edit.label, color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                Text(draft.edit.where, color = colors.textSecondary, fontFamily = LocalCodeFontFamily.current, fontSize = SmallText)
                Spacer(Modifier.height(10.dp))
                val preview = draft.preview
                when {
                    preview.loading -> LinearProgressIndicator(Modifier.fillMaxWidth(), color = colors.primary, trackColor = colors.border)
                    preview.error != null -> Text(preview.error, color = colors.fault, fontSize = 12.sp, lineHeight = 16.sp)
                    else -> preview.value?.let { shown ->
                        Lines("Now", shown.before, colors.textSecondary)
                        Spacer(Modifier.height(8.dp))
                        Lines("After", shown.after, colors.textPrimary)
                        Spacer(Modifier.height(8.dp))
                        Say("Nothing changes until you rebuild the app. The change stays until you remove it.")
                    }
                }
                DialogFooter {
                    DialogSecondaryButton(if (preview.error != null) "Back" else "Cancel", onClick = onCancel)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton("Keep", enabled = preview.value != null, onClick = onKeep)
                }
            }
        }
    }
}

@Composable
private fun Lines(title: String, lines: List<String>, color: androidx.compose.ui.graphics.Color) {
    val colors = LocalELFTraceColors.current
    Text(title, color = colors.address, fontSize = 11.sp)
    lines.forEach { Text(it, color = color, fontFamily = LocalCodeFontFamily.current, fontSize = 11.5.sp, lineHeight = 16.sp) }
}

/** The changes kept so far, above the package's pages, and the way to a rebuilt app. */
@Composable
internal fun EditsBar(edits: List<DexEdit>, onRemove: (DexEdit) -> Unit, onRebuild: () -> Unit, others: Int = 0) {
    val colors = LocalELFTraceColors.current
    var open by rememberSaveable { mutableStateOf(false) }
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = colors.card,
        modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp)
    ) {
        Column(Modifier.padding(horizontal = 10.dp, vertical = 4.dp)) {
            if (edits.isNotEmpty()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        if (edits.size == 1) "1 change to the code" else "${edits.size} changes to the code",
                        color = colors.textPrimary,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.weight(1f)
                    )
                    DialogTextButton(if (open) "Hide" else "Show", onClick = { open = !open })
                    DialogTextButton("Rebuild App", tint = colors.primary, onClick = onRebuild)
                }
            }
            if (others > 0) {
                Text(
                    if (others == 1) {
                        "1 change belongs to another version of this app and is not used here."
                    } else {
                        "$others changes belong to another version of this app and are not used here."
                    },
                    color = colors.textSecondary,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                    modifier = Modifier.padding(vertical = 4.dp)
                )
            }
            if (open) {
                edits.forEach { edit ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(edit.label, color = colors.textPrimary, fontFamily = LocalCodeFontFamily.current, fontSize = 11.5.sp)
                            Text(
                                edit.where,
                                color = colors.textSecondary,
                                fontFamily = LocalCodeFontFamily.current,
                                fontSize = SmallText,
                                maxLines = 1,
                                overflow = TextOverflow.StartEllipsis
                            )
                        }
                        DialogTextButton("Remove", onClick = { onRemove(edit) })
                    }
                }
            }
        }
    }
}
