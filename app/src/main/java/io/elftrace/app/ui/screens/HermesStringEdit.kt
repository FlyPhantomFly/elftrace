package io.elftrace.app.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.HermesStringPreview
import io.elftrace.app.core.models.HermesStringUse
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.viewmodel.HermesStringEditState

/**
 * One string of the table: its new text and, while it is typed, the
 * instructions that will read differently.
 */
@Composable
internal fun HermesStringEditView(
    state: HermesStringEditState,
    onText: (String) -> Unit,
    onBack: () -> Unit,
    onXrefs: () -> Unit,
    onPatch: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalELFTraceColors.current
    val string = state.string ?: return
    Column(modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack, enabled = !state.applying, modifier = Modifier.touchIconSize()) {
                Icon(
                    Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = tr("Back to the string table"),
                    tint = colors.primary,
                    modifier = Modifier.size(18.dp)
                )
            }
            Spacer(Modifier.width(4.dp))
            Text(
                text = tr("String #%s", string.id),
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary,
                modifier = Modifier.weight(1f)
            )
            if (string.identifier) MetaChip("property name")
        }
        Spacer(Modifier.height(6.dp))
        Text(
            text = "\"${string.value}\"",
            color = colors.textSecondary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.5.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(Modifier.height(8.dp))
        HermesCompactValueField(
            label = "New value",
            state = rememberReportingFieldState(state.text, key = state.string?.id, onChange = onText),
            isError = state.refusal != null
        )
        state.refusal?.let {
            Spacer(Modifier.height(6.dp))
            Text(
                it, color = colors.fault, fontSize = 12.sp,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
            )
        }
        Spacer(Modifier.height(12.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Eyebrow(usesTitle(state.preview), Modifier.weight(1f))
            if (state.checking) {
                CircularProgressIndicator(Modifier.size(12.dp), color = colors.primary, strokeWidth = 1.5.dp)
            }
        }
        Spacer(Modifier.height(4.dp))
        Uses(state, Modifier.weight(1f, fill = false))
        DialogFooter(horizontalArrangement = Arrangement.SpaceBetween) {
            DialogSecondaryButton(label = "XREFs", enabled = !state.applying, accent = true, onClick = onXrefs)
            DialogPrimaryButton(
                label = "Patch String",
                loading = state.applying,
                enabled = state.canApply,
                onClick = onPatch
            )
        }
    }
}

@Composable
private fun Uses(state: HermesStringEditState, modifier: Modifier) {
    val colors = LocalELFTraceColors.current
    val preview = state.preview
    LazyColumn(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (preview == null) {
            item { Quiet("Scanning function bytecode") }
            return@LazyColumn
        }
        preview.error?.let { error ->
            item { Text(error, color = colors.fault, fontSize = 12.sp) }
            return@LazyColumn
        }
        items(preview.notes) { note -> AnnotationText(note) }
        items(preview.places, key = { "${it.functionId}:${it.offset}" }) { place -> UseRow(place, state.changed) }
        val rest = preview.uses - preview.places.size
        if (rest > 0) item { Quiet("%,d more".format(rest)) }
    }
}

@Composable
private fun UseRow(place: HermesStringUse, changed: Boolean) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.fillMaxWidth()) {
        Row {
            Text(
                text = place.name,
                color = colors.primary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = "#${place.functionId}+0x${"%x".format(place.offset)}",
                color = colors.address,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = SmallText
            )
        }
        CodeLine(place.before, if (changed) colors.textSecondary else colors.textPrimary)
        if (changed && place.after != place.before) CodeLine(place.after, colors.textPrimary, "→ ")
    }
}

@Composable
private fun CodeLine(text: String, color: androidx.compose.ui.graphics.Color, lead: String = "  ") {
    Text(
        text = lead + text,
        color = color,
        fontFamily = LocalCodeFontFamily.current,
        fontSize = SmallText,
        lineHeight = 14.sp,
        maxLines = 2,
        overflow = TextOverflow.Ellipsis
    )
}

@Composable
private fun Quiet(text: String) {
    Text(text, color = LocalELFTraceColors.current.textSecondary, fontSize = 12.sp)
}

internal fun usesTitle(preview: HermesStringPreview?): String = when {
    preview == null || preview.error != null -> "USES"
    preview.uses == 0 -> "NOT USED BY CODE"
    else -> "${plural(preview.uses, "USE", "USES")} IN ${plural(preview.functions, "FUNCTION", "FUNCTIONS")}"
}
