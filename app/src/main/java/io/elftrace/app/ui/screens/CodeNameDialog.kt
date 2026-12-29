package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.automirrored.filled.StickyNote2
import androidx.compose.material.icons.filled.AccountTree
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.elftrace.app.core.Messages
import io.elftrace.app.core.models.XRefItem
import io.elftrace.app.ui.theme.DialogCloseButton
import io.elftrace.app.ui.theme.DialogFooter
import io.elftrace.app.ui.theme.DialogPrimaryButton
import io.elftrace.app.ui.theme.DialogSecondaryButton
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SheetActionTile
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.WideDialogMax
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.viewmodel.CodeName
import io.elftrace.app.viewmodel.ELFTraceViewModel

/** What [CodeNameCard] can ask for. */
internal class CodeNameActions(
    val open: () -> Unit = {},
    val rename: (String) -> Unit = {},
    val findUses: () -> Unit = {},
    val openUse: (XRefItem) -> Unit = {},
    val note: (String) -> Unit = {},
    val close: () -> Unit = {}
)

private enum class NamePage { Actions, Rename, Note, Uses }

/** [CodeNameCard] for [name] in the open library. */
@Composable
internal fun FunctionDialog(viewModel: ELFTraceViewModel, name: CodeName, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val current by viewModel.currentAddress.collectAsState()
    val bookmarks by viewModel.bookmarks.collectAsState()
    var uses by remember(name) { mutableStateOf<List<XRefItem>?>(null) }
    fun leave(then: () -> Unit) {
        onDismiss()
        then()
    }
    Dialog(onDismiss, DialogProperties(usePlatformDefaultWidth = false)) {
        CodeNameCard(
            name = name,
            current = name.address == current,
            note = bookmarks.firstOrNull { it.address == name.address }?.note.orEmpty(),
            uses = uses,
            actions = CodeNameActions(
                open = { leave { viewModel.selectFunction(name.address, name.name) } },
                rename = { new ->
                    leave {
                        viewModel.renameFunction(name.address, new) { ok ->
                            val text = if (ok) "Function renamed" else "Rename failed"
                            Messages.show(text)
                        }
                    }
                },
                findUses = { viewModel.loadXrefsFor(name.address) { uses = it } },
                openUse = { use ->
                    leave {
                        val caller = use.caller_func ?: "sub_%08X".format(use.from_address)
                        viewModel.selectFunction(use.from_address, caller)
                    }
                },
                note = { leave { viewModel.setNote(name.address, name.name, it) } },
                close = onDismiss
            ),
            modifier = Modifier.padding(horizontal = 20.dp, vertical = 16.dp)
        )
    }
}

/**
 * One function named in the code: open it, rename it, see who uses it, note
 * something about it. [current] is the function already on screen, which needs
 * no Open. [uses] is null until they are found.
 */
@Composable
internal fun CodeNameCard(
    name: CodeName,
    current: Boolean,
    note: String,
    uses: List<XRefItem>?,
    actions: CodeNameActions,
    modifier: Modifier = Modifier
) {
    val colors = LocalELFTraceColors.current
    var page by rememberSaveable(name.address) { mutableStateOf(NamePage.Actions) }
    Surface(
        shape = RoundedCornerShape(20.dp),
        color = colors.surface,
        border = BorderStroke(1.dp, colors.border),
        modifier = modifier.widthIn(max = WideDialogMax).fillMaxWidth().heightIn(max = dialogMaxHeight())
    ) {
        Column(
            Modifier
                // The list of uses scrolls itself.
                .then(if (page == NamePage.Uses) Modifier else Modifier.verticalScroll(rememberScrollState()))
                .padding(start = 16.dp, end = 16.dp, top = 14.dp, bottom = 12.dp)
        ) {
            Text(
                text = "0x%08X".format(name.address),
                color = colors.address,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 11.sp
            )
            Text(
                text = name.name,
                color = colors.textPrimary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(10.dp))
            when (page) {
                NamePage.Actions -> {
                    if (note.isNotEmpty()) {
                        NoteLine(note, Modifier.padding(bottom = 10.dp)) { page = NamePage.Note }
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        val tiles = listOfNotNull(
                            Triple("Open", Icons.AutoMirrored.Filled.ArrowForward, actions.open).takeIf { !current },
                            Triple("Rename", Icons.Default.Edit, { page = NamePage.Rename }),
                            Triple("Find Uses", Icons.Default.AccountTree) {
                                page = NamePage.Uses
                                actions.findUses()
                            },
                            Triple(
                                if (note.isEmpty()) "Add Note" else "Edit Note",
                                Icons.AutoMirrored.Filled.StickyNote2
                            ) { page = NamePage.Note }
                        )
                        tiles.chunked(2).forEach { row ->
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                row.forEach { (label, icon, click) ->
                                    SheetActionTile(label, icon, click, Modifier.weight(1f))
                                }
                            }
                        }
                    }
                    DialogFooter { DialogCloseButton(actions.close) }
                }
                NamePage.Rename -> TextPage(
                    initial = name.name,
                    label = "Name",
                    singleLine = true,
                    canSave = { it.isNotBlank() && it.trim() != name.name },
                    onBack = { page = NamePage.Actions },
                    onSave = { actions.rename(it.trim()) }
                )
                NamePage.Note -> TextPage(
                    initial = note,
                    label = "Note",
                    hint = if (note.isEmpty()) "This also bookmarks the function." else "Clear the text to remove the note.",
                    singleLine = false,
                    canSave = { it.trim() != note },
                    onBack = { page = NamePage.Actions },
                    onSave = { actions.note(it.trim()) }
                )
                NamePage.Uses -> {
                    UsesList(uses, Modifier.weight(1f, fill = false), actions.openUse)
                    DialogFooter {
                        DialogSecondaryButton("Back", onClick = { page = NamePage.Actions })
                    }
                }
            }
        }
    }
}

@Composable
private fun UsesList(uses: List<XRefItem>?, modifier: Modifier, onOpen: (XRefItem) -> Unit) {
    val colors = LocalELFTraceColors.current
    if (uses.isNullOrEmpty()) {
        Text(
            if (uses == null) "Looking for uses" else "Nothing in this library uses it directly.",
            color = colors.textSecondary,
            fontSize = 12.sp
        )
        return
    }
    Text(plural(uses.size, "use"), color = colors.textSecondary, fontSize = 12.sp)
    LazyColumn(modifier) {
        items(uses) { use ->
            FlatRow(onClick = { onOpen(use) }, onClickLabel = "Open") {
                Column(Modifier.weight(1f)) {
                    Text(
                        use.caller_func ?: "0x%08X".format(use.from_address),
                        color = colors.textPrimary,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = 12.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        "0x%08X   ${use.instruction}".format(use.from_address),
                        color = colors.textSecondary,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = SmallText,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
private fun TextPage(
    initial: String,
    label: String,
    singleLine: Boolean,
    canSave: (String) -> Boolean,
    onBack: () -> Unit,
    onSave: (String) -> Unit,
    hint: String? = null
) {
    val colors = LocalELFTraceColors.current
    var text by rememberSaveable { mutableStateOf(initial) }
    OutlinedTextField(
        value = text,
        // A note is a remark, not a document; it is read in a few lines.
        onValueChange = { text = it.take(MAX_NOTE) },
        label = { Text(label) },
        singleLine = singleLine,
        maxLines = if (singleLine) 1 else 6,
        modifier = Modifier.fillMaxWidth(),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = colors.primary,
            unfocusedBorderColor = colors.border,
            focusedTextColor = colors.textPrimary,
            unfocusedTextColor = colors.textPrimary
        )
    )
    if (hint != null) {
        Text(hint, color = colors.textSecondary, fontSize = 11.sp, modifier = Modifier.padding(top = 4.dp))
    }
    DialogFooter {
        DialogSecondaryButton("Back", onClick = onBack)
        Spacer(Modifier.width(8.dp))
        DialogPrimaryButton("Save", onClick = { onSave(text) }, enabled = canSave(text))
    }
}

/** The user's note on a function, wherever that function is shown. */
@Composable
internal fun NoteLine(note: String, modifier: Modifier = Modifier, onEdit: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = colors.card,
        modifier = modifier.fillMaxWidth().clickable(onClickLabel = "Edit the note", role = Role.Button, onClick = onEdit)
    ) {
        Text(
            note,
            color = colors.textPrimary,
            fontSize = 12.sp,
            lineHeight = 16.sp,
            maxLines = 4,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
        )
    }
}

private const val MAX_NOTE = 2000
