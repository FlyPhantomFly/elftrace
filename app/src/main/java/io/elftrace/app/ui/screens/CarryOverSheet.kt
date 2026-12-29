package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.ui.theme.DialogFooter
import io.elftrace.app.ui.theme.DialogPrimaryButton
import io.elftrace.app.ui.theme.DialogSecondaryButton
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.ui.theme.heading
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.CarryMatch
import io.elftrace.app.viewmodel.CarryOver
import io.elftrace.app.viewmodel.CarryOverState
import io.elftrace.app.viewmodel.Confidence

/** What the sheet can do; a test records it instead. */
internal interface CarryOverActions {
    fun compare(state: CarryOverState.Offer)
    fun toggle(index: Int)
    fun chooseAll(all: Boolean)
    fun apply()
    fun dismiss()
}

@Composable
internal fun CarryOverDialog(state: CarryOverState, carry: CarryOver) {
    if (state == CarryOverState.Hidden) return
    val actions = object : CarryOverActions {
        override fun compare(state: CarryOverState.Offer) = carry.start(state.from)
        override fun toggle(index: Int) = carry.toggle(index)
        override fun chooseAll(all: Boolean) = carry.chooseAll(all)
        override fun apply() = carry.apply()
        override fun dismiss() = carry.dismiss()
    }
    Dialog(onDismissRequest = carry::dismiss) {
        val colors = LocalELFTraceColors.current
        BoxWithConstraints {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = colors.surface,
                border = BorderStroke(1.dp, colors.border),
                modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight(maxHeight, fraction = 0.9f, max = 680.dp))
            ) {
                CarryOverSheet(state, actions)
            }
        }
    }
}

@Composable
internal fun CarryOverSheet(state: CarryOverState, actions: CarryOverActions) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
        Text(tr("Carry over your work"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
        Spacer(Modifier.height(6.dp))
        when (state) {
            CarryOverState.Hidden -> Unit
            is CarryOverState.Offer -> {
                Paragraph(
                    "An earlier ${state.from.displayName} has names or bookmarks" +
                        (if (state.from.label.isNotEmpty()) " (${state.from.label})" else "") +
                        ". Compare it with the one you opened and carry them over? You choose which, " +
                        "after seeing how sure each match is."
                )
                DialogFooter {
                    DialogSecondaryButton(label = "Not now", onClick = actions::dismiss)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(label = "Compare", onClick = { actions.compare(state) })
                }
            }
            is CarryOverState.Comparing -> {
                Paragraph("Comparing with ${state.from.title}… A large library takes a while.")
                Spacer(Modifier.height(10.dp))
                LinearProgressIndicator(Modifier.fillMaxWidth(), color = colors.primary, trackColor = colors.border)
                DialogFooter { DialogSecondaryButton(label = "Cancel", onClick = actions::dismiss) }
            }
            is CarryOverState.Ready -> Ready(state, actions)
            is CarryOverState.Done -> {
                Paragraph(state.message)
                DialogFooter { DialogPrimaryButton(label = "Close", onClick = actions::dismiss) }
            }
            is CarryOverState.Failed -> {
                Text(state.message, color = colors.fault, fontSize = 13.sp, lineHeight = 18.sp)
                DialogFooter { DialogPrimaryButton(label = "Close", onClick = actions::dismiss) }
            }
        }
    }
}

@Composable
private fun Paragraph(text: String) {
    Text(text, color = LocalELFTraceColors.current.textPrimary, fontSize = 13.sp, lineHeight = 18.sp)
}

@Composable
private fun androidx.compose.foundation.layout.ColumnScope.Ready(state: CarryOverState.Ready, actions: CarryOverActions) {
    val colors = LocalELFTraceColors.current
    val plan = state.plan
    val notes = listOfNotNull(
        plural(plan.matches.size, "match", "matches") + " from ${state.from.title}",
        plan.already.takeIf { it > 0 }?.let { "$it already here" },
        plan.unmatched.takeIf { it > 0 }?.let { "$it without a partner" },
        plan.patches.takeIf { it > 0 }?.let { plural(it, "patch", "patches") + " not carried: the bytes differ" }
    )
    Text(notes.joinToString("  ·  "), color = colors.textSecondary, fontSize = 12.sp, lineHeight = 16.sp)
    if (plan.matches.isEmpty()) {
        Spacer(Modifier.height(8.dp))
        Paragraph("Nothing to carry over.")
        DialogFooter { DialogPrimaryButton(label = "Close", onClick = actions::dismiss) }
        return
    }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.End, modifier = Modifier.fillMaxWidth()) {
        DialogTextButton(label = "None", onClick = { actions.chooseAll(false) })
        DialogTextButton(label = "All", onClick = { actions.chooseAll(true) })
    }
    LazyColumn(Modifier.weight(1f, fill = false).fillMaxWidth()) {
        itemsIndexed(state.plan.matches) { index, match -> MatchRow(match, index in state.chosen) { actions.toggle(index) } }
    }
    DialogFooter {
        DialogSecondaryButton(label = "Cancel", onClick = actions::dismiss)
        Spacer(Modifier.width(8.dp))
        DialogPrimaryButton(
            label = tr("Carry over %s", state.chosen.size),
            onClick = actions::apply,
            enabled = state.chosen.isNotEmpty()
        )
    }
}

@Composable
private fun MatchRow(match: CarryMatch, chosen: Boolean, onToggle: () -> Unit) {
    val colors = LocalELFTraceColors.current
    fun hex(a: Long) = "0x" + java.lang.Long.toHexString(a)
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .toggleable(value = chosen, role = Role.Checkbox, onValueChange = { onToggle() })
    ) {
        Checkbox(
            checked = chosen,
            onCheckedChange = null,
            colors = CheckboxDefaults.colors(checkedColor = colors.primary, uncheckedColor = colors.textSecondary)
        )
        Spacer(Modifier.width(8.dp))
        Column(Modifier.weight(1f).padding(vertical = 6.dp)) {
            Text(
                (if (match.kind == CarryMatch.Kind.NAME) "" else "Bookmark  ") + match.name,
                color = colors.textPrimary,
                fontSize = 13.sp,
                fontFamily = LocalCodeFontFamily.current,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                "${hex(match.oldAddress)} → ${hex(match.newAddress)}  ${match.target}" +
                    (if (match.movedToStart) "  (start of the changed function)" else ""),
                color = colors.textSecondary,
                fontSize = 11.sp,
                lineHeight = 15.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            if (match.note.isNotEmpty()) {
                Text(match.note, color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
            }
        }
        Text(
            tr(match.confidence.label) + if (match.confidence == Confidence.HIGH) "" else " ${(match.similarity * 100).toInt()}%",
            color = when (match.confidence) {
                Confidence.HIGH -> colors.address
                Confidence.MEDIUM -> colors.primary
                Confidence.LOW -> colors.fault
            },
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}
