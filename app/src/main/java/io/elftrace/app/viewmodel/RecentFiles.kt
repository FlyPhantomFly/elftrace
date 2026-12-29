package io.elftrace.app.viewmodel

import com.google.gson.GsonBuilder
import io.elftrace.app.core.InputShelf
import io.elftrace.app.core.db.BookmarkRecord
import io.elftrace.app.core.db.JournalRecord
import io.elftrace.app.core.db.KIND_ELF
import io.elftrace.app.core.db.KIND_PACKAGE
import io.elftrace.app.core.db.RECENT_LIMIT
import io.elftrace.app.core.db.RenameRecord
import io.elftrace.app.core.db.SessionNotes
import io.elftrace.app.core.db.SessionRecord
import io.elftrace.app.core.db.WorkspaceStore
import java.io.File
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** A remembered file. Without a copy it opens only from where the user got it. */
data class RecentFile(
    val notes: SessionNotes,
    /** For an app: it is installed, so it opens from there. */
    val hasCopy: Boolean,
    val open: Boolean,
    /** A loaded `script.json` is kept for it. */
    val hasScript: Boolean = false
) {
    val session: SessionRecord get() = notes.session
    val hasNotes: Boolean get() = notes.renames + notes.bookmarks + notes.patches > 0
}

enum class NoteKind { NAMES, SCRIPT, BOOKMARKS, PATCHES }

/** What the sheet asks before it does it. */
sealed interface RecentQuestion {
    data class Rename(val file: RecentFile) : RecentQuestion
    data class Clear(val file: RecentFile, val kind: NoteKind) : RecentQuestion
    data class Remove(val file: RecentFile) : RecentQuestion
    data object FreeSpace : RecentQuestion

    /** A notes file was read: what merging it would change. */
    data class Import(val plan: NotesPlan) : RecentQuestion
}

data class RecentFilesState(
    val visible: Boolean = false,
    val files: List<RecentFile> = emptyList(),
    val usage: InputShelf.Usage = InputShelf.Usage(0, 0),
    val question: RecentQuestion? = null,
    /** The outcome of the last action. */
    val message: String? = null,
    val failed: Boolean = false
) {
    /** For the row on the start screen: all pinned files and the last few others. */
    val rows: List<RecentFile>
        get() = files.filter { it.session.pinned } + files.filterNot { it.session.pinned }.take(RECENT_LIMIT)

    val row: List<SessionRecord> get() = rows.map { it.session }
}

/** The files the workspace remembers, their copies, and what the user did in them. */
class RecentFiles(
    private val scope: CoroutineScope,
    private val store: WorkspaceStore,
    private val shelf: InputShelf,
    private val io: CoroutineContext,
    /** Key of the open file, empty for none. */
    private val openKey: () -> String,
    /** Paths that must not go away under the open document. */
    private val inUse: () -> Set<String>,
    /** Opens the open file again, after its notes changed. */
    private val reopen: () -> Unit,
    /** The bytecode edits of the app with this key changed. */
    private val packageChanged: (String) -> Unit = {},
    private val installed: (packageName: String) -> Boolean = { false },
    /** Writes an export where the user finds it, and says where. */
    private val publish: (name: String, bytes: ByteArray) -> String
) {
    private val _state = MutableStateFlow(RecentFilesState())
    val state: StateFlow<RecentFilesState> = _state.asStateFlow()

    /** One change at a time: pinning copies a file, which a second tap would race. */
    private val turn = Mutex()

    fun show() {
        _state.update { it.copy(visible = true, question = null, message = null) }
        act { null }
    }

    fun hide() = _state.update { it.copy(visible = false, question = null, message = null) }

    fun ask(question: RecentQuestion) = _state.update { it.copy(question = question, message = null) }

    fun dismissQuestion() = _state.update { it.copy(question = null) }

    /** Reads everything again. */
    suspend fun refresh() {
        val next = withContext(io) {
            val files = store.files()
            shelf.tidy(files.filter { it.session.pinned }.map { it.session.fileKey }.toSet(), inUse())
            val open = openKey()
            val scripts = shelf.scriptKeys()
            val rows = files.map {
                val session = it.session
                RecentFile(
                    it,
                    hasCopy = if (session.kind == KIND_PACKAGE) {
                        session.path.isNotEmpty() && installed(session.path)
                    } else {
                        shelf.candidates(session.fileKey, session.path).isNotEmpty()
                    },
                    open = session.fileKey == open,
                    hasScript = session.fileKey in scripts
                )
            }
            rows to shelf.usage(inUse())
        }
        _state.update { it.copy(files = next.first, usage = next.second) }
    }

    /** The copy of [session] whose content is what the workspace knows. */
    suspend fun locate(session: SessionRecord): File? = withContext(io) {
        shelf.candidates(session.fileKey, session.path)
            .firstOrNull { runCatching { WorkspaceStore.fileKey(it) }.getOrNull() == session.fileKey }
            // The newest copies survive when the cache is pruned.
            ?.also { it.setLastModified(System.currentTimeMillis()) }
    }

    fun togglePin(file: RecentFile) = act {
        val session = file.session
        if (!session.pinned && session.kind != KIND_PACKAGE) {
            val copy = locate(session) ?: throw IllegalStateException(
                "${session.title} has no copy to keep. Open the file again, then pin it."
            )
            shelf.pin(session.fileKey, copy)
        }
        store.setPinned(session.fileKey, !session.pinned)
        null
    }

    fun rename(file: RecentFile, label: String) = act {
        // The file's own name needs no label, and follows the file.
        store.setLabel(file.session.fileKey, label.takeIf { it.trim() != file.session.displayName }.orEmpty())
        null
    }

    fun clear(file: RecentFile, kind: NoteKind) = act {
        val key = file.session.fileKey
        when (kind) {
            NoteKind.NAMES -> {
                store.clearRenames(key)
                store.clearVariables(key)
            }
            NoteKind.SCRIPT -> shelf.removeScript(key)
            NoteKind.BOOKMARKS -> store.clearBookmarks(key)
            NoteKind.PATCHES -> store.clearJournal(key)
        }
        changed(key)
        null
    }

    /** Whatever shows the notes of [key] reads them again. */
    private suspend fun changed(key: String) {
        if (key == openKey()) reopen()
        if (store.session(key)?.kind == KIND_PACKAGE) packageChanged(key)
    }

    fun remove(file: RecentFile) = act {
        val key = file.session.fileKey
        if (key == openKey()) throw IllegalStateException("${file.session.title} is open")
        store.forgetSession(key)
        shelf.remove(key)
        if (file.session.kind == KIND_PACKAGE) packageChanged(key)
        null
    }

    fun freeSpace() = act {
        shelf.free(inUse())
        null
    }

    /** Reads a notes file and asks with what merging it would change. */
    fun previewImport(bytes: ByteArray) {
        scope.launch {
            turn.withLock {
                val outcome = try {
                    withContext(io) {
                        if (bytes.size > NotesImport.MAX_BYTES) throw IllegalArgumentException("This is not a notes file")
                        val notes = NotesImport.parse(bytes.decodeToString())
                        val key = notes.sha256
                        NotesImport.plan(
                            notes,
                            known = store.session(key) != null,
                            renames = store.renames(key),
                            bookmarks = store.bookmarks(key),
                            journal = store.journal(key),
                            variables = store.variables(key)
                        )
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    _state.update { it.copy(question = null, message = e.message ?: "The file could not be read", failed = true) }
                    return@withLock
                }
                _state.update {
                    if (outcome.empty) {
                        it.copy(question = null, message = "Everything in this notes file is here already", failed = false)
                    } else {
                        it.copy(question = RecentQuestion.Import(outcome), message = null)
                    }
                }
            }
        }
    }

    /** Merges what [plan] lists; the open file takes it at once. */
    fun import(plan: NotesPlan) = act {
        val notes = plan.notes
        val key = notes.sha256
        val dropped = mutableListOf<String>()
        store.importNotes(
            fileKey = key,
            session = if (plan.known) {
                null
            } else {
                SessionRecord(
                    key, notes.packageName.orEmpty(), notes.file.ifEmpty { "Imported notes" }, System.currentTimeMillis(),
                    kind = if (notes.packageName == null) KIND_ELF else KIND_PACKAGE
                )
            },
            renames = (plan.newNames.map { it.address to it.name } + plan.changedNames.map { it.address to it.after })
                .map { (address, name) -> RenameRecord(key, address, name) },
            bookmarks = plan.newBookmarks.map {
                BookmarkRecord(fileKey = key, address = it.address, name = it.name, note = it.note)
            },
            notes = plan.changedNotes.map { it.address to it.after },
            journal = plan.newPatches.mapNotNull { patch ->
                when (patch) {
                    is ImportedPatch.Bytes -> JournalRecord(
                        fileKey = key, address = patch.address, kind = "import",
                        original = patch.original, patched = patch.patched
                    )
                    is ImportedPatch.Hermes -> HermesEdits.record(key, patch.edit)
                        ?: null.also { dropped += "a Hermes edit over 1 MB" }
                    is ImportedPatch.Dex -> DexEdits.record(key, patch.kept)
                }
            },
            variables = plan.newVariables
        )
        changed(key)
        val title = notes.file.ifEmpty { "the file" }
        "Imported into $title" + (if (plan.known) "" else ". Open the file to use them") +
            (if (dropped.isEmpty()) "" else "; left out ${dropped.size} Hermes edit(s) too large to keep")
    }

    fun export(file: RecentFile) = act {
        "Saved to " + publish("${file.session.title}.notes.json", notesOf(file.session).toByteArray())
    }

    private suspend fun notesOf(session: SessionRecord): String {
        val key = session.fileKey
        val journal = store.journal(key)
        val app = session.kind == KIND_PACKAGE
        return GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create().toJson(
            listOfNotNull(
                "format" to "elftrace-notes",
                "version" to if (app) NotesImport.VERSION else 1,
                "file" to session.displayName,
                "sha256" to key,
                if (app) "package" to session.path else null,
                "names" to store.renames(key).map {
                    linkedMapOf("address" to hex(it.address), "name" to it.name)
                },
                "bookmarks" to store.bookmarks(key).map {
                    linkedMapOf("address" to hex(it.address), "name" to it.name, "note" to it.note)
                },
                "variables" to store.variables(key).map {
                    linkedMapOf("function" to hex(it.function), "variable" to it.variable, "name" to it.name, "type" to it.type)
                },
                "patches" to journal.map {
                    DexEdits.decode(it)?.let(DexEdits::write) ?: HermesEdits.decode(it)?.let { edit ->
                        linkedMapOf("kind" to edit.kind.journal, "id" to edit.id, "text" to edit.text)
                    } ?: linkedMapOf(
                        "address" to hex(it.address),
                        "original" to hex(it.original),
                        "patched" to hex(it.patched)
                    )
                }
            ).toMap()
        )
    }

    private fun hex(address: Long) = "0x" + java.lang.Long.toHexString(address)

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    /** Runs [work], shows what it returns or why it failed, and the new list. */
    private fun act(work: suspend () -> String?) {
        scope.launch {
            turn.withLock {
                val (message, failed) = try {
                    withContext(io) { work() } to false
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    (e.message ?: "It did not work") to true
                }
                _state.update { it.copy(question = null, message = message, failed = failed) }
                try {
                    refresh()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    _state.update { it.copy(message = "Could not read the list: ${e.message}", failed = true) }
                }
            }
        }
    }
}
