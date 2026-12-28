package io.elftrace.app.ui.screens

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.elftrace.app.ui.theme.DialogFooter
import io.elftrace.app.ui.theme.DialogPrimaryButton
import io.elftrace.app.ui.theme.DialogSecondaryButton
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.WideDialogMax
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.CodeVariable
import io.elftrace.app.viewmodel.ELFTraceViewModel

/** [VariableCard] for a variable of the function on screen. */
@Composable
internal fun VariableDialog(viewModel: ELFTraceViewModel, variable: CodeVariable, onDismiss: () -> Unit) {
    val context = LocalContext.current
    var error by rememberSaveable(variable) { mutableStateOf<String?>(null) }
    fun save(name: String, type: String) {
        viewModel.renameVariable(variable.function, variable.original, name, type) { refused ->
            if (refused == null) {
                onDismiss()
                Toast.makeText(context, if (name.isBlank() && type.isBlank()) "Back to ${variable.original}" else "Variable saved", Toast.LENGTH_SHORT).show()
            } else {
                error = refused
            }
        }
    }
    Dialog(onDismiss, DialogProperties(usePlatformDefaultWidth = false)) {
        VariableCard(
            variable = variable,
            error = error,
            onSave = ::save,
            onForget = { save("", "") },
            onClose = onDismiss,
            modifier = Modifier.padding(horizontal = 20.dp, vertical = 16.dp)
        )
    }
}

/**
 * A parameter or local variable: its name and the type its declaration shows.
 * [error] is the engine's reason it refused the last try. [onForget] goes back
 * to the decompiler's own name, when the user had changed it.
 */
@Composable
internal fun VariableCard(
    variable: CodeVariable,
    error: String?,
    onSave: (name: String, type: String) -> Unit,
    onForget: () -> Unit,
    onClose: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalELFTraceColors.current
    var name by rememberSaveable(variable) { mutableStateOf(variable.name) }
    var type by rememberSaveable(variable) { mutableStateOf(variable.type) }
    val changed = variable.name != variable.original || variable.type.isNotEmpty()
    val fieldColors = OutlinedTextFieldDefaults.colors(
        focusedBorderColor = colors.primary,
        unfocusedBorderColor = colors.border,
        focusedTextColor = colors.textPrimary,
        unfocusedTextColor = colors.textPrimary
    )
    Surface(
        shape = RoundedCornerShape(20.dp),
        color = colors.surface,
        border = BorderStroke(1.dp, colors.border),
        modifier = modifier.widthIn(max = WideDialogMax).fillMaxWidth().heightIn(max = dialogMaxHeight())
    ) {
        Column(
            Modifier
                .verticalScroll(rememberScrollState())
                .padding(start = 16.dp, end = 16.dp, top = 14.dp, bottom = 12.dp)
        ) {
            Text(tr("Variable"), color = colors.address, fontSize = 11.sp)
            Text(
                if (variable.name == variable.original) variable.original else "${variable.name}  (${variable.original})",
                color = colors.textPrimary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(10.dp))
            OutlinedTextField(
                value = name,
                onValueChange = { name = it.take(128) },
                label = { Text(tr("Name")) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false),
                modifier = Modifier.fillMaxWidth(),
                colors = fieldColors
            )
            Spacer(Modifier.height(6.dp))
            OutlinedTextField(
                value = type,
                onValueChange = { type = it.take(128) },
                label = { Text(tr("Type")) },
                placeholder = { Text("e.g. char * or struct session *") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false),
                modifier = Modifier.fillMaxWidth(),
                colors = fieldColors
            )
            Text(
                error ?: "The type shows in the declaration. It does not change how the rest is decompiled.",
                color = if (error != null) colors.fault else colors.textSecondary,
                fontSize = 11.sp,
                lineHeight = 15.sp,
                modifier = Modifier.padding(top = 4.dp)
            )
            DialogFooter {
                if (changed) {
                    DialogTextButton(label = "Reset", onClick = onForget)
                    Spacer(Modifier.width(8.dp))
                }
                DialogSecondaryButton("Cancel", onClick = onClose)
                Spacer(Modifier.width(8.dp))
                DialogPrimaryButton(
                    "Save",
                    onClick = { onSave(name.trim(), type.trim()) },
                    enabled = name.isNotBlank() && (name.trim() != variable.name || type.trim() != variable.type)
                )
            }
        }
    }
}
