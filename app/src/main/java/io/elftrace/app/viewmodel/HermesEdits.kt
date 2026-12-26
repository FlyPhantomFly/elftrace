package io.elftrace.app.viewmodel

import io.elftrace.app.core.db.JournalRecord
import io.elftrace.app.core.db.WorkspaceStore
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

/** One change to an open bundle: new text for a string, or new HASM for a function. */
data class HermesEdit(val kind: Kind, val id: Int, val text: String) {
    enum class Kind(val journal: String) {
        STRING("hbc-string"),
        FUNCTION("hbc-function")
    }
}

/** How many edits the open bundle has, and how many of them are too large to be kept. */
data class HermesEditCount(val total: Int = 0, val unsaved: Int = 0)

/** What [HermesEdits.restore] came to. */
data class HermesReplay(val applied: Int, val refused: Int)

/**
 * The edits of the open bundle, in the order they were made, and their copy in
 * the workspace. The engine keeps no history of a bundle, so an undo opens the
 * file again and makes every edit but the last one.
 *
 * Not thread-safe: the view model calls it on its one native thread.
 */
class HermesEdits(private val store: WorkspaceStore) {
    private class Entry(val edit: HermesEdit, val row: Long?)

    private var key = ""
    private val entries = mutableListOf<Entry>()

    val count: HermesEditCount get() = HermesEditCount(entries.size, entries.count { it.row == null })

    /**
     * Makes the edits remembered for [fileKey] again. [apply] returns why the
     * engine refused one, or null. A refused edit stays in the workspace, since
     * another version of the app may take it, but is not part of this session.
     */
    suspend fun restore(fileKey: String, apply: (HermesEdit) -> String?): HermesReplay {
        close()
        key = fileKey
        if (fileKey.isEmpty()) return HermesReplay(0, 0)
        var refused = 0
        for (record in store.journal(fileKey)) {
            val edit = decode(record)
            if (edit != null && apply(edit) == null) {
                entries += Entry(edit, record.id)
            } else {
                refused++
            }
        }
        return HermesReplay(entries.size, refused)
    }

    /** Notes an edit the engine took; [count] says whether it could be kept. */
    suspend fun record(edit: HermesEdit) {
        val packed = pack(edit.text)
        val row = if (key.isEmpty() || packed.size > MAX_STORED) {
            null
        } else {
            store.appendJournal(key, edit.id.toLong(), edit.kind.journal, ByteArray(0), packed)
        }
        entries += Entry(edit, row)
    }

    /**
     * Makes every edit but the last on a fresh copy of the bundle. The last one
     * is forgotten only when all the others were taken again; otherwise this
     * returns the reason and nothing changes.
     */
    suspend fun undo(apply: (HermesEdit) -> String?): String? {
        val last = entries.lastOrNull() ?: return "There is nothing to undo"
        for (entry in entries.dropLast(1)) {
            apply(entry.edit)?.let { return "An earlier edit could not be made again: $it" }
        }
        last.row?.let { store.removeJournal(it) }
        entries.removeAt(entries.lastIndex)
        return null
    }

    fun close() {
        key = ""
        entries.clear()
    }

    companion object {
        /** SQLite hands a row to Android through a window of 2 MB. */
        internal const val MAX_STORED = 1 shl 20

        /** The edit in [record], or null when it is no Hermes edit or cannot be read. */
        fun decode(record: JournalRecord): HermesEdit? {
            val kind = HermesEdit.Kind.entries.firstOrNull { it.journal == record.kind } ?: return null
            val text = runCatching {
                GZIPInputStream(ByteArrayInputStream(record.patched)).use { it.readBytes().decodeToString() }
            }.getOrNull() ?: return null
            return HermesEdit(kind, record.address.toInt(), text)
        }

        /** The journal row for [edit] in [fileKey]'s workspace; null when too large to keep. */
        fun record(fileKey: String, edit: HermesEdit): JournalRecord? {
            val packed = pack(edit.text)
            if (packed.size > MAX_STORED) return null
            return JournalRecord(
                fileKey = fileKey, address = edit.id.toLong(), kind = edit.kind.journal,
                original = ByteArray(0), patched = packed
            )
        }

        private fun pack(text: String): ByteArray {
            val out = ByteArrayOutputStream()
            GZIPOutputStream(out).use { it.write(text.encodeToByteArray()) }
            return out.toByteArray()
        }
    }
}
