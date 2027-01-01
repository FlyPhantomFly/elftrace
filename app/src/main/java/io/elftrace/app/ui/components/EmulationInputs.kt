package io.elftrace.app.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SelectableChip
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.rowHeight
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.EmulationForm
import io.elftrace.app.viewmodel.JavaArgument

/** The inputs few runs need, folded away until they are. */
@Composable
internal fun MoreInputs(form: EmulationForm, open: Boolean, onOpen: (Boolean) -> Unit, onForm: (EmulationForm) -> Unit) {
    val colors = LocalELFTraceColors.current
    Row(
        Modifier
            .fillMaxWidth()
            .clickable(role = Role.Button) { onOpen(!open) }
            .heightIn(min = rowHeight(tall = 48.dp, compact = 36.dp)),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            if (form.extras > 0) tr("More Inputs   %s set", form.extras) else tr("More Inputs"),
            color = colors.primary,
            fontSize = 12.5.sp,
            modifier = Modifier.weight(1f)
        )
        Icon(
            if (open) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
            contentDescription = null,
            tint = colors.primary,
            modifier = Modifier.size(20.dp)
        )
    }
    if (!open) return
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            SelectableChip("Hex", !form.bufferIsText, { onForm(form.copy(bufferIsText = false)) })
            SelectableChip("Text", form.bufferIsText, { onForm(form.copy(bufferIsText = true)) })
        }
        Field("Buffer", form.buffer, if (form.bufferIsText) "hello" else "41 42 00") { onForm(form.copy(buffer = it)) }
        Hint("Placed in memory and passed as the first argument. The result shows what the run left in it.")

        form.java.forEachIndexed { at, value ->
            fun change(new: JavaArgument?) =
                onForm(form.copy(java = form.java.toMutableList().apply { if (new == null) removeAt(at) else set(at, new) }))
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Field("No.", value.index, "2", Modifier.width(68.dp)) { change(value.copy(index = it)) }
                Field(
                    if (value.isObject) "Java class" else "Java string",
                    value.text,
                    if (value.isObject) "android/content/Context" else "",
                    Modifier.weight(1f)
                ) { change(value.copy(text = it)) }
                IconButton({ change(null) }) {
                    Icon(Icons.Default.Close, "Remove this Java value", tint = colors.textSecondary, modifier = Modifier.size(16.dp))
                }
            }
        }
        Row {
            DialogTextButton("Add Java String", { onForm(form.copy(java = form.java + JavaArgument())) }, tint = colors.primary)
            DialogTextButton(
                "Add Java Object",
                { onForm(form.copy(java = form.java + JavaArgument(isObject = true))) },
                tint = colors.primary
            )
        }
        Hint("Parameters count from 0. In a native method 0 is the JNIEnv and 1 the object or class, so its first own parameter is 2.")

        Field("Call first", form.setup, "0x84ed0, 1") { onForm(form.copy(setup = it)) }
        Hint("An address and its arguments, run before the function in the same memory.")

        Field("Stub returns", form.stubReturns, "fgets=0, getenv=hello") {
            onForm(form.copy(stubReturns = it))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            SelectableChip("Log import calls", form.stubLog, { onForm(form.copy(stubLog = !form.stubLog)) })
        }
        Hint("Override imported function stubs: name=number returns that value, name=text returns a heap C string. *suffix / prefix* match names, * matches all. Log records each call's arguments and return value.")

        Field("Package name", form.app.packageName, "com.example.app") {
            onForm(form.copy(app = form.app.copy(packageName = it)))
        }
        Field("Path of its APK", form.app.codePath, "/data/app/…/base.apk") {
            onForm(form.copy(app = form.app.copy(codePath = it)))
        }
        Hint("What a Context answers when the function asks which app it is in.")
    }
}

@Composable
private fun Hint(text: String) =
    Text(text, color = LocalELFTraceColors.current.textSecondary, fontSize = SmallText, lineHeight = 14.sp)

@Composable
private fun Field(
    label: String, value: String, placeholder: String, modifier: Modifier = Modifier, onChange: (String) -> Unit
) {
    val colors = LocalELFTraceColors.current
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(tr(label), maxLines = 1) },
        placeholder = { Text(placeholder, maxLines = 1) },
        singleLine = true,
        modifier = modifier.fillMaxWidth(),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = colors.primary,
            unfocusedBorderColor = colors.border,
            focusedTextColor = colors.textPrimary,
            unfocusedTextColor = colors.textPrimary
        )
    )
}
