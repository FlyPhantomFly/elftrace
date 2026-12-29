package io.elftrace.app.ui.screens

import android.text.format.DateUtils
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material.icons.outlined.PushPin
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.core.db.KIND_ELF
import io.elftrace.app.core.db.KIND_PACKAGE
import io.elftrace.app.core.db.SessionRecord
import io.elftrace.app.core.readAtMost
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.viewmodel.NoteKind
import io.elftrace.app.viewmodel.RecentFile
import io.elftrace.app.viewmodel.RecentFiles
import io.elftrace.app.viewmodel.RecentFilesState
import io.elftrace.app.viewmodel.RecentQuestion

/** What the sheet can do; a test records it instead. */
internal interface RecentFilesActions {
    fun open(session: SessionRecord)
    fun togglePin(file: RecentFile)
    fun export(file: RecentFile)
    fun ask(question: RecentQuestion)
    fun rename(file: RecentFile, label: String)
    fun confirm(question: RecentQuestion)
    fun dismissQuestion()
    fun hide()

    /** Opens Android's picker for a notes file. */
    fun pickNotes()

    /** Compares [file] with the open library and offers to carry its work over. */
    fun carryOver(file: RecentFile)
}

/** The Recent Files sheet of the start screen, in its window. */
@Composable
internal fun RecentFilesDialog(
    state: RecentFilesState,
    recent: RecentFiles,
    onOpen: (SessionRecord) -> Unit,
    onCarryOver: (SessionRecord) -> Unit = {}
) {
    if (!state.visible) return
    val context = androidx.compose.ui.platform.LocalContext.current
    val picker = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val bytes = runCatching {
                context.contentResolver.openInputStream(uri)?.use { input ->
                    // One byte past the limit is enough to refuse it.
                    input.readAtMost(io.elftrace.app.viewmodel.NotesImport.MAX_BYTES + 1)
                }
            }.getOrNull()
            recent.previewImport(bytes ?: ByteArray(0))
        }
    }
    val actions = remember(recent, onOpen) {
        object : RecentFilesActions {
            override fun open(session: SessionRecord) {
                recent.hide()
                onOpen(session)
            }
            override fun togglePin(file: RecentFile) = recent.togglePin(file)
            override fun export(file: RecentFile) = recent.export(file)
            override fun ask(question: RecentQuestion) = recent.ask(question)
            override fun rename(file: RecentFile, label: String) = recent.rename(file, label)
            override fun confirm(question: RecentQuestion) = when (question) {
                is RecentQuestion.Clear -> recent.clear(question.file, question.kind)
                is RecentQuestion.Remove -> recent.remove(question.file)
                RecentQuestion.FreeSpace -> recent.freeSpace()
                is RecentQuestion.Import -> recent.import(question.plan)
                is RecentQuestion.Rename -> Unit
            }
            override fun dismissQuestion() = recent.dismissQuestion()
            override fun hide() = recent.hide()
            override fun carryOver(file: RecentFile) {
                recent.hide()
                onCarryOver(file.session)
            }
            override fun pickNotes() = picker.launch(arrayOf("application/json", "text/plain", "application/octet-stream"))
        }
    }
    // Back leaves a question first, then the sheet.
    Dialog(onDismissRequest = { if (state.question != null) recent.dismissQuestion() else recent.hide() }) {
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
                RecentFilesSheet(state, actions)
            }
        }
    }
}

@Composable
internal fun RecentFilesSheet(
    state: RecentFilesState,
    actions: RecentFilesActions,
    now: Long = System.currentTimeMillis()
) {
    Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
        when (val question = state.question) {
            null -> FileList(state, actions, now)
            is RecentQuestion.Rename -> RenameForm(question.file, actions)
            else -> Confirmation(question, state, actions)
        }
    }
}

@Composable
private fun ColumnScope.FileList(state: RecentFilesState, actions: RecentFilesActions, now: Long) {
    val colors = LocalELFTraceColors.current
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        Box(Modifier.weight(1f)) { Title("Recent files") }
        DialogTextButton(label = "Import notes", onClick = actions::pickNotes, tint = colors.primary)
    }
    Text(
        "Their copies take ${formatSize(state.usage.total)}. What you noted in a file stays until you clear it.",
        color = colors.textSecondary,
        fontSize = 12.sp,
        lineHeight = 16.sp
    )
    state.message?.let {
        Spacer(Modifier.height(8.dp))
        Text(
            it,
            color = if (state.failed) colors.fault else colors.primary,
            fontSize = 12.sp,
            lineHeight = 16.sp,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
        )
    }
    Spacer(Modifier.height(8.dp))
    LazyColumn(Modifier.weight(1f, fill = false).fillMaxWidth()) {
        if (state.files.isEmpty()) {
            item {
                Text(
                    "Files you open are listed here.",
                    color = colors.textPrimary, fontSize = 13.sp, modifier = Modifier.padding(vertical = 12.dp)
                )
            }
        }
        items(state.files, key = { it.session.fileKey }) { FileRow(it, actions, now) }
    }
    DialogFooter {
        if (state.usage.freeable > 0) {
            DialogSecondaryButton(
                label = tr("Free %s", formatSize(state.usage.freeable)),
                onClick = { actions.ask(RecentQuestion.FreeSpace) }
            )
            Spacer(Modifier.width(8.dp))
        }
        DialogPrimaryButton(label = "Close", onClick = actions::hide)
    }
}

@Composable
private fun FileRow(file: RecentFile, actions: RecentFilesActions, now: Long) {
    val colors = LocalELFTraceColors.current
    val session = file.session
    val canOpen = file.hasCopy && !file.open
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        Column(
            Modifier
                .weight(1f)
                .clip(RoundedCornerShape(6.dp))
                .then(
                    if (canOpen) {
                        Modifier.clickable(role = Role.Button, onClickLabel = "Open") { actions.open(session) }
                    } else {
                        Modifier
                    }
                )
                .heightIn(min = 48.dp)
                .padding(vertical = 7.dp)
        ) {
            Text(
                session.title,
                color = if (file.hasCopy) colors.textPrimary else colors.textSecondary,
                fontSize = 13.sp,
                fontFamily = LocalCodeFontFamily.current,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            if (session.label.isNotEmpty()) Line(session.displayName)
            Line(
                listOfNotNull(
                    tr(if (file.open) "Open now" else openedAt(session.lastOpened, now)),
                    session.size.takeIf { it > 0 }?.let(::formatSize)
                ).joinToString("  ·  ")
            )
            notesLine(file)?.let { Line(it, colors.primary) }
            if (!file.hasCopy) {
                Line(
                    if (session.kind == KIND_PACKAGE) {
                        "Not installed. Open its APK again to go on."
                    } else {
                        "No copy here. Open the file again to go on."
                    },
                    colors.fault
                )
            }
        }
        IconToggleButton(
            checked = session.pinned,
            onCheckedChange = { actions.togglePin(file) },
            enabled = file.hasCopy || session.pinned,
            modifier = Modifier.semantics {
                stateDescription = if (session.pinned) "Pinned" else "Not pinned"
            }
        ) {
            Icon(
                if (session.pinned) Icons.Filled.PushPin else Icons.Outlined.PushPin,
                contentDescription = "Pin ${session.title}",
                tint = when {
                    session.pinned -> colors.primary
                    file.hasCopy -> colors.textSecondary
                    else -> colors.textSecondary.copy(alpha = 0.4f)
                },
                modifier = Modifier.size(18.dp)
            )
        }
        OverflowMenu(
            contentDescription = "Actions for ${session.title}",
            actions = listOfNotNull(
                OverflowAction("Rename") { actions.ask(RecentQuestion.Rename(file)) },
                OverflowAction("Export notes", enabled = file.hasNotes) { actions.export(file) },
                OverflowAction(
                    "Carry over to the open library",
                    enabled = !file.open &&
                        file.hasCopy &&
                        session.kind == KIND_ELF &&
                        file.notes.renames + file.notes.bookmarks > 0
                ) { actions.carryOver(file) },
                clearAction(file, NoteKind.NAMES, file.notes.renames, actions),
                clearAction(file, NoteKind.SCRIPT, if (file.hasScript) 1 else 0, actions),
                clearAction(file, NoteKind.BOOKMARKS, file.notes.bookmarks, actions),
                clearAction(file, NoteKind.PATCHES, file.notes.patches, actions),
                OverflowAction("Remove", enabled = !file.open) { actions.ask(RecentQuestion.Remove(file)) }
            )
        )
    }
}

private fun clearAction(file: RecentFile, kind: NoteKind, count: Int, actions: RecentFilesActions): OverflowAction? =
    if (count == 0) {
        null
    } else {
        OverflowAction("Clear ${counted(kind, count)}") { actions.ask(RecentQuestion.Clear(file, kind)) }
    }

@Composable
private fun Line(text: String, color: androidx.compose.ui.graphics.Color = LocalELFTraceColors.current.textSecondary) {
    Text(text, color = color, fontSize = 11.sp, lineHeight = 15.sp)
}

@Composable
private fun Title(text: String) {
    Text(tr(text), color = LocalELFTraceColors.current.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
    Spacer(Modifier.height(6.dp))
}

@Composable
private fun RenameForm(file: RecentFile, actions: RecentFilesActions) {
    val colors = LocalELFTraceColors.current
    var name by rememberSaveable(file.session.fileKey) { mutableStateOf(file.session.title) }
    Title("Rename")
    Text(
        "Only the name shown in ELFTrace changes. Leave it empty for ${file.session.displayName}.",
        color = colors.textSecondary, fontSize = 12.sp, lineHeight = 16.sp
    )
    Spacer(Modifier.height(10.dp))
    OutlinedTextField(
        value = name,
        onValueChange = { name = it },
        singleLine = true,
        label = { Text(tr("Name")) },
        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
        keyboardActions = KeyboardActions(onDone = { actions.rename(file, name) }),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = colors.primary,
            unfocusedBorderColor = colors.border,
            focusedTextColor = colors.textPrimary,
            unfocusedTextColor = colors.textPrimary
        ),
        modifier = Modifier.fillMaxWidth()
    )
    DialogFooter {
        DialogSecondaryButton(label = "Cancel", onClick = actions::dismissQuestion)
        Spacer(Modifier.width(8.dp))
        DialogPrimaryButton(label = "Rename", onClick = { actions.rename(file, name) })
    }
}

@Composable
private fun ColumnScope.Confirmation(question: RecentQuestion, state: RecentFilesState, actions: RecentFilesActions) {
    val (title, text, button) = wording(question, state)
    Title(title)
    Text(
        text,
        color = LocalELFTraceColors.current.textPrimary,
        fontSize = 13.sp,
        lineHeight = 18.sp,
        modifier = Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())
    )
    DialogFooter {
        DialogSecondaryButton(label = "Cancel", onClick = actions::dismissQuestion)
        Spacer(Modifier.width(8.dp))
        DialogPrimaryButton(label = button, onClick = { actions.confirm(question) })
    }
}

@Composable
private fun wording(question: RecentQuestion, state: RecentFilesState): Triple<String, String, String> =
    when (question) {
        is RecentQuestion.Clear -> {
            val notes = question.file.notes
            val title = question.file.session.title
            when (question.kind) {
                NoteKind.NAMES -> Triple(
                    "Clear ${counted(question.kind, notes.renames)}?",
                    "The functions of $title get their original names back, those from Library Functions " +
                        "included. This cannot be undone.",
                    "Clear"
                )
                NoteKind.SCRIPT -> Triple(
                    "Clear ${counted(question.kind, 1)}?",
                    "The names from the script.json you loaded for $title go away. Names you gave yourself " +
                        "stay. Load the file again to get the others back.",
                    "Clear"
                )
                NoteKind.BOOKMARKS -> Triple(
                    "Clear ${counted(question.kind, notes.bookmarks)}?",
                    "The bookmarks in $title are deleted. This cannot be undone.",
                    "Clear"
                )
                NoteKind.PATCHES -> Triple(
                    "Clear ${counted(question.kind, notes.patches)}?",
                    (
                        if (question.file.session.kind == KIND_PACKAGE) {
                            "Your changes to the code of $title are deleted. Copies you rebuilt are not changed. "
                        } else {
                            "$title goes back to its original bytes. Files you saved are not changed. "
                        }
                        ) + "This cannot be undone.",
                    "Clear"
                )
            }
        }
        is RecentQuestion.Remove -> Triple(
            tr("Remove %s?", question.file.session.title),
            (notesLine(question.file, " and ")?.let { "This also deletes its $it, for good. " } ?: "") +
                "The file you opened it from is not touched.",
            "Remove"
        )
        is RecentQuestion.Import -> importWording(question.plan)
        else -> Triple(
            tr("Free %s?", formatSize(state.usage.freeable)),
            "The copies of files that are neither pinned nor open are deleted. The list and your names, " +
                "bookmarks and patches stay: open a file again from where it is to go on.",
            "Free space"
        )
    }

/** What an import adds and changes, as the user will see it before saying yes. */
internal fun importWording(plan: io.elftrace.app.viewmodel.NotesPlan): Triple<String, String, String> {
    val file = plan.notes.file.ifEmpty { "this file" }
    val lines = mutableListOf<String>()
    if (!plan.known) {
        lines += "$file is not in Recent Files. Its notes are kept and appear when you open the file."
    }
    fun hex(a: Long) = "0x" + java.lang.Long.toHexString(a)
    val adds = listOf(
        plural(plan.newNames.size, "new name"),
        plural(plan.newBookmarks.size, "new bookmark"),
        plural(plan.newPatches.size, "new patch", "new patches"),
        plural(plan.newVariables.size, "named variable")
    ).filterNot { it.startsWith("0 ") }
    if (adds.isNotEmpty()) lines += "Adds " + adds.joinToString(", ") + "."
    if (plan.changedNames.isNotEmpty()) {
        lines += "Renames " + plural(plan.changedNames.size, "function") + ":"
        plan.changedNames.take(8).forEach { lines += "  ${hex(it.address)}  ${it.before} → ${it.after}" }
        if (plan.changedNames.size > 8) lines += "  and ${plan.changedNames.size - 8} more"
    }
    if (plan.changedNotes.isNotEmpty()) {
        lines += "Replaces " + plural(plan.changedNotes.size, "note") + ":"
        plan.changedNotes.take(4).forEach { lines += "  ${hex(it.address)}  “${it.before.take(40)}” → “${it.after.take(40)}”" }
    }
    if (plan.skippedPatches.isNotEmpty()) {
        lines += "Leaves out " + plural(plan.skippedPatches.size, "patch", "patches") +
            ": you already changed the same bytes another way."
    }
    if (plan.unchanged > 0) lines += plural(plan.unchanged, "entry", "entries") + " are here already."
    return Triple("Import notes for $file?", lines.joinToString("\n"), "Merge")
}

private fun counted(kind: NoteKind, count: Int): String = when (kind) {
    NoteKind.NAMES -> plural(count, "name")
    NoteKind.SCRIPT -> "Il2Cpp names"
    NoteKind.BOOKMARKS -> plural(count, "bookmark")
    NoteKind.PATCHES -> plural(count, "patch", "patches")
}

/** `12 names  ·  1 patch`, or null without any. */
internal fun notesLine(file: RecentFile, separator: String = "  ·  "): String? = listOf(
    NoteKind.NAMES to file.notes.renames,
    NoteKind.SCRIPT to if (file.hasScript) 1 else 0,
    NoteKind.BOOKMARKS to file.notes.bookmarks,
    NoteKind.PATCHES to file.notes.patches
).filter { it.second > 0 }.joinToString(separator) { counted(it.first, it.second) }.ifEmpty { null }

internal fun openedAt(time: Long, now: Long): String =
    if (now - time < DateUtils.MINUTE_IN_MILLIS) {
        "Just now"
    } else {
        DateUtils.getRelativeTimeSpanString(time, now, DateUtils.MINUTE_IN_MILLIS).toString()
    }
