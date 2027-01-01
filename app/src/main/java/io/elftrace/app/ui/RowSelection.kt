package io.elftrace.app.ui

import android.content.Context
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.focusable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.input.pointer.PointerKeyboardModifiers
import androidx.compose.ui.input.pointer.isCtrlPressed
import androidx.compose.ui.input.pointer.isShiftPressed
import androidx.compose.ui.platform.ClipboardManager
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.Messages
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.rowHeight
import io.elftrace.app.ui.theme.touchIconSize
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.KeyCommand
import io.elftrace.app.viewmodel.KeyCommands

/** The rows picked in one list. While any is, a tap adds or removes a row. */
@Stable
class RowSelection<K : Any> {
    var keys by mutableStateOf(emptySet<K>())
        private set

    // Where a Shift range starts: the row picked last on its own.
    private var anchor: K? = null

    val active: Boolean get() = keys.isNotEmpty()

    operator fun contains(key: K): Boolean = key in keys

    fun toggle(key: K) {
        keys = if (key in keys) keys - key else keys + key
        anchor = key
    }

    /** Drops the picked rows that the list no longer has. */
    fun keep(present: Set<K>) {
        if (keys.any { it !in present }) keys = keys intersect present
    }

    fun clear() {
        keys = emptySet()
        anchor = null
    }

    /**
     * A tap or click on [key]: Shift takes the rows from the last picked one,
     * Ctrl adds or removes it, and without either it is opened unless rows are
     * being picked. [order] is the list as shown.
     */
    fun click(key: K, shift: Boolean, ctrl: Boolean, order: () -> List<K>, open: () -> Unit) {
        when {
            shift -> {
                val rows = order()
                val from = rows.indexOf(anchor ?: key)
                val to = rows.indexOf(key)
                if (from < 0 || to < 0) return toggle(key)
                keys = keys + rows.subList(minOf(from, to), maxOf(from, to) + 1)
                if (anchor == null) anchor = key
            }
            ctrl || active -> toggle(key)
            else -> open()
        }
    }

    fun click(key: K, modifiers: PointerKeyboardModifiers, order: () -> List<K>, open: () -> Unit) =
        click(key, modifiers.isShiftPressed, modifiers.isCtrlPressed, order, open)
}

/** What can be done with the picked rows; Back and the cross end picking. */
@Composable
fun SelectionBar(
    selection: RowSelection<*>,
    modifier: Modifier = Modifier,
    actions: @Composable RowScope.() -> Unit
) {
    if (!selection.active) return
    BackHandler { selection.clear() }
    // A search field left in focus would keep Ctrl+C for itself. Clearing the
    // focus is not enough: with a keyboard it goes back to the first field.
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) { focus.requestFocus() }
    val colors = LocalELFTraceColors.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .background(colors.primary.copy(alpha = 0.12f), RoundedCornerShape(8.dp))
            .heightIn(min = rowHeight(tall = 48.dp, compact = 36.dp))
            .padding(start = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            "${"%,d".format(java.util.Locale.US, selection.keys.size)} selected",
            color = colors.textPrimary,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f).focusRequester(focus).focusable()
                .semantics { liveRegion = LiveRegionMode.Polite }
        )
        actions()
        IconButton(onClick = selection::clear, modifier = Modifier.touchIconSize()) {
            Icon(
                Icons.Default.Close,
                contentDescription = tr("End selection"),
                tint = colors.textSecondary,
                modifier = Modifier.size(18.dp)
            )
        }
    }
}

@Composable
fun SelectionAction(label: String, onClick: () -> Unit) = DialogTextButton(label = label, onClick = onClick)

/** Runs [action] when the keyboard asks for [command] and this screen can do it now. */
@Composable
fun OnKeyCommand(commands: KeyCommands, command: KeyCommand, enabled: Boolean = true, action: () -> Unit) {
    val pending by commands.pending.collectAsState()
    val current by rememberUpdatedState(action)
    LaunchedEffect(pending, enabled) {
        if (enabled && pending?.command == command && commands.take(command)) current()
    }
}

/**
 * The clipboard goes through a 1 MB system buffer shared with every other call
 * of the app: a longer text would crash it.
 */
internal const val MAX_COPY_CHARS = 250_000

/** Copies [text] and says so with [done], or says that it is too long. */
fun copyText(context: Context, clipboard: ClipboardManager, text: String, done: String) {
    val message = if (text.length > MAX_COPY_CHARS) {
        "Too much for the clipboard. Export it instead."
    } else {
        clipboard.setText(AnnotatedString(text))
        done
    }
    Messages.show(message)
}
