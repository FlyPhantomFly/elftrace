package io.elftrace.app.viewmodel

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import io.elftrace.app.core.db.BookmarkRecord
import io.elftrace.app.core.db.JournalRecord
import io.elftrace.app.core.db.RenameRecord
import io.elftrace.app.core.db.VariableRecord

/** A notes file read back: what **Export notes** wrote for one file. */
data class ImportedNotes(
    val file: String,
    val sha256: String,
    val names: List<ImportedName>,
    val bookmarks: List<ImportedBookmark>,
    val patches: List<ImportedPatch>,
    /** Names and types of variables in decompiled code; absent before 4.1. */
    val variables: List<VariableRecord> = emptyList(),
    /** The app the notes are about, when they are bytecode edits and not notes on one file. */
    val packageName: String? = null
)

data class ImportedName(val address: Long, val name: String)

data class ImportedBookmark(val address: Long, val name: String, val note: String)

sealed interface ImportedPatch {
    /** Bytes of a library: [original] are what the file had, [patched] what replaces them. */
    data class Bytes(val address: Long, val original: ByteArray, val patched: ByteArray) : ImportedPatch {
        override fun equals(other: Any?) = other is Bytes &&
            other.address == address &&
            other.original.contentEquals(original) &&
            other.patched.contentEquals(patched)

        override fun hashCode() = address.hashCode() * 31 + patched.contentHashCode()
    }

    /** A string or function of a Hermes bundle. */
    data class Hermes(val edit: HermesEdit) : ImportedPatch

    /** A change to an app's bytecode. */
    data class Dex(val kept: KeptDexEdit) : ImportedPatch
}

/** A change the import would make to a name or note the user already has. */
data class NoteChange(val address: Long, val before: String, val after: String)

/**
 * What merging [notes] into the workspace would do. Names and notes from the
 * file replace different ones here; a patch is added unless the same one is
 * there, and skipped when another patch already changes the same address,
 * since two patches on one spot cannot both hold.
 */
data class NotesPlan(
    val notes: ImportedNotes,
    /** The file is in the workspace already; otherwise it is added, without a copy. */
    val known: Boolean,
    val newNames: List<ImportedName>,
    val changedNames: List<NoteChange>,
    val newBookmarks: List<ImportedBookmark>,
    val changedNotes: List<NoteChange>,
    val newPatches: List<ImportedPatch>,
    val skippedPatches: List<ImportedPatch>,
    /** Entries that are here already, unchanged. */
    val unchanged: Int,
    /** Variables that are new here or named or typed differently. */
    val newVariables: List<VariableRecord> = emptyList()
) {
    val empty: Boolean
        get() = newNames.isEmpty() &&
            changedNames.isEmpty() &&
            newBookmarks.isEmpty() &&
            changedNotes.isEmpty() &&
            newPatches.isEmpty() &&
            newVariables.isEmpty()
}

/** Reads notes files and works out what importing one changes. */
object NotesImport {
    /** Larger than any export: a file this big is not a notes file. */
    const val MAX_BYTES = 32 * 1024 * 1024

    /** Written for notes with bytecode edits, which 4.4 cannot read; everything else is still version 1. */
    const val VERSION = 2
    private val SHA256 = Regex("^[0-9a-f]{64}$")

    /** Parses an export; the message of the exception says what is wrong with it. */
    fun parse(text: String): ImportedNotes {
        val root = try {
            JsonParser.parseString(text)
        } catch (_: Exception) {
            null
        }
        if (root == null || !root.isJsonObject) throw IllegalArgumentException("This is not a notes file")
        val obj = root.asJsonObject
        if (obj.string("format") != "elftrace-notes") {
            throw IllegalArgumentException("This is not a notes file from ELFTrace")
        }
        val version = obj.get("version")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asInt
        if (version != 1 && version != VERSION) throw IllegalArgumentException("This notes file is from a newer ELFTrace (version $version)")
        val sha = obj.string("sha256")?.lowercase()
            ?.takeIf { SHA256.matches(it) }
            ?: throw IllegalArgumentException("The notes file does not say which file it belongs to")
        val names = obj.array("names").mapIndexed { i, it ->
            val o = it.objectOr("name $i")
            ImportedName(o.address("name $i"), o.string("name")?.takeIf(String::isNotBlank) ?: bad("name $i"))
        }
        val bookmarks = obj.array("bookmarks").mapIndexed { i, it ->
            val o = it.objectOr("bookmark $i")
            ImportedBookmark(o.address("bookmark $i"), o.string("name").orEmpty(), o.string("note").orEmpty())
        }
        val patches = obj.array("patches").mapIndexed { i, it ->
            val o = it.objectOr("patch $i")
            val kind = HermesEdit.Kind.entries.firstOrNull { k -> k.journal == o.string("kind") }
            if (o.has("dex_sha256")) {
                ImportedPatch.Dex(DexEdits.read(o) ?: bad("patch $i"))
            } else if (kind != null) {
                val id = o.get("id")?.takeIf { j -> j.isJsonPrimitive && j.asJsonPrimitive.isNumber }?.asInt
                    ?: bad("patch $i")
                ImportedPatch.Hermes(HermesEdit(kind, id, o.string("text") ?: bad("patch $i")))
            } else {
                val original = hexBytes(o.string("original")) ?: bad("patch $i")
                val patched = hexBytes(o.string("patched")) ?: bad("patch $i")
                if (patched.isEmpty() || original.size != patched.size) bad("patch $i")
                ImportedPatch.Bytes(o.address("patch $i"), original, patched)
            }
        }
        val variables = obj.array("variables").mapIndexed { i, it ->
            val o = it.objectOr("variable $i")
            val function = o.string("function")?.removePrefix("0x")?.toLongOrNull(16) ?: bad("variable $i")
            VariableRecord(
                sha,
                function,
                o.string("variable")?.takeIf(String::isNotBlank) ?: bad("variable $i"),
                o.string("name")?.takeIf(String::isNotBlank) ?: bad("variable $i"),
                o.string("type").orEmpty()
            )
        }
        return ImportedNotes(obj.string("file").orEmpty(), sha, names, bookmarks, patches, variables, obj.string("package"))
    }

    /** Compares [notes] with what the workspace holds for its file. */
    fun plan(
        notes: ImportedNotes,
        known: Boolean,
        renames: List<RenameRecord>,
        bookmarks: List<BookmarkRecord>,
        journal: List<JournalRecord>,
        variables: List<VariableRecord> = emptyList()
    ): NotesPlan {
        var unchanged = 0
        val names = renames.associate { it.address to it.name }
        val newNames = mutableListOf<ImportedName>()
        val changedNames = mutableListOf<NoteChange>()
        // The last name for an address wins, as it would in the app.
        for (n in notes.names.associateBy { it.address }.values) {
            when (val mine = names[n.address]) {
                null -> newNames += n
                n.name -> unchanged++
                else -> changedNames += NoteChange(n.address, mine, n.name)
            }
        }
        val marks = bookmarks.associateBy { it.address }
        val newBookmarks = mutableListOf<ImportedBookmark>()
        val changedNotes = mutableListOf<NoteChange>()
        for (b in notes.bookmarks.associateBy { it.address }.values) {
            val mine = marks[b.address]
            when {
                mine == null -> newBookmarks += b
                b.note.isEmpty() || b.note == mine.note -> unchanged++
                else -> changedNotes += NoteChange(b.address, mine.note, b.note)
            }
        }
        val hermes = journal.mapNotNull { HermesEdits.decode(it) }.toMutableSet()
        val dex = journal.mapNotNull { DexEdits.decode(it) }.toMutableList()
        val bytes = journal.filter { it.kind != DexEdits.JOURNAL && HermesEdits.decode(it) == null }
            .map { ImportedPatch.Bytes(it.address, it.original, it.patched) }
            .toMutableList()
        val newPatches = mutableListOf<ImportedPatch>()
        val skipped = mutableListOf<ImportedPatch>()
        for (p in notes.patches) {
            when (p) {
                is ImportedPatch.Hermes -> if (p.edit in hermes) {
                    unchanged++
                } else {
                    newPatches += p
                    hermes += p.edit
                }
                is ImportedPatch.Dex -> when {
                    p.kept in dex -> unchanged++
                    dex.any { it.clashesWith(p.kept) } -> skipped += p
                    else -> {
                        newPatches += p
                        dex += p.kept
                    }
                }
                is ImportedPatch.Bytes -> when {
                    bytes.any { it == p } -> unchanged++
                    bytes.any { overlaps(it, p) } -> skipped += p
                    else -> {
                        newPatches += p
                        bytes += p
                    }
                }
            }
        }
        val mine = variables.associateBy { it.function to it.variable }
        val newVariables = mutableListOf<VariableRecord>()
        for (v in notes.variables.associateBy { it.function to it.variable }.values) {
            val here = mine[v.function to v.variable]
            if (here != null && here.name == v.name && here.type == v.type) unchanged++ else newVariables += v
        }
        return NotesPlan(
            notes, known, newNames, changedNames, newBookmarks, changedNotes, newPatches, skipped, unchanged,
            newVariables
        )
    }

    private fun overlaps(a: ImportedPatch.Bytes, b: ImportedPatch.Bytes): Boolean =
        a.address < b.address + b.patched.size && b.address < a.address + a.patched.size

    private fun bad(what: String): Nothing = throw IllegalArgumentException("The notes file has a broken $what")

    private fun JsonObject.string(name: String): String? =
        get(name)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString

    private fun JsonObject.array(name: String): List<JsonElement> =
        get(name)?.takeIf { it.isJsonArray }?.asJsonArray?.toList().orEmpty()

    private fun JsonElement.objectOr(what: String): JsonObject = if (isJsonObject) asJsonObject else bad(what)

    private fun JsonObject.address(what: String): Long {
        val text = string("address") ?: bad(what)
        return text.removePrefix("0x").toLongOrNull(16)?.takeIf { it >= 0 } ?: bad(what)
    }

    private fun hexBytes(text: String?): ByteArray? {
        if (text == null || text.length % 2 != 0) return null
        return ByteArray(text.length / 2) { i ->
            text.substring(i * 2, i * 2 + 2).toIntOrNull(16)?.toByte() ?: return null
        }
    }
}
