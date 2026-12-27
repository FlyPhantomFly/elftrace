package io.elftrace.app.viewmodel

import io.elftrace.app.core.db.BookmarkRecord
import io.elftrace.app.core.db.JournalRecord
import io.elftrace.app.core.db.RenameRecord
import io.elftrace.app.core.db.VariableRecord
import io.elftrace.app.ui.screens.importWording
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Reading an exported notes file back, and what merging it would change. */
class NotesImportTest {
    private val key = "a".repeat(64)

    private fun file(
        names: String = """[{"address":"0x10","name":"check"},{"address":"0x20","name":"verify"}]""",
        bookmarks: String = """[{"address":"0x10","name":"check","note":"looks at the signature"}]""",
        patches: String = """[{"address":"0x30","original":"00","patched":"1f"},""" +
            """{"kind":"hbc-string","id":4,"text":"hello"}]""",
        sha: String = key
    ) = """{"format":"elftrace-notes","version":1,"file":"libx.so","sha256":"$sha",
        "names":$names,"bookmarks":$bookmarks,"patches":$patches}"""

    @Test
    fun `an export is read with every kind of note`() {
        val notes = NotesImport.parse(file())
        assertEquals("libx.so", notes.file)
        assertEquals(key, notes.sha256)
        assertEquals(listOf(ImportedName(0x10, "check"), ImportedName(0x20, "verify")), notes.names)
        assertEquals(listOf(ImportedBookmark(0x10, "check", "looks at the signature")), notes.bookmarks)
        assertEquals(
            listOf(
                ImportedPatch.Bytes(0x30, byteArrayOf(0), byteArrayOf(0x1f)),
                ImportedPatch.Hermes(HermesEdit(HermesEdit.Kind.STRING, 4, "hello"))
            ),
            notes.patches
        )
    }

    @Test
    fun `files that are not notes, or broken ones, say what is wrong`() {
        val cases = mapOf(
            "not json" to "This is not a notes file",
            "[]" to "This is not a notes file",
            """{"format":"other"}""" to "This is not a notes file from ELFTrace",
            """{"format":"elftrace-notes","version":2}""" to "This notes file is from a newer ELFTrace (version 2)",
            """{"format":"elftrace-notes","version":1,"sha256":"xyz"}""" to
                "The notes file does not say which file it belongs to",
            file(names = """[{"address":"zz","name":"a"}]""") to "The notes file has a broken name 0",
            file(names = """[{"address":"0x1","name":" "}]""") to "The notes file has a broken name 0",
            file(patches = """[{"address":"0x1","original":"00","patched":"0102"}]""") to
                "The notes file has a broken patch 0",
            file(patches = """[{"address":"0x1","original":"0","patched":"1"}]""") to
                "The notes file has a broken patch 0"
        )
        for ((text, message) in cases) {
            assertEquals(text, message, assertThrows(IllegalArgumentException::class.java) { NotesImport.parse(text) }.message)
        }
    }

    @Test
    fun `the plan lists what is new, what changes and what is skipped`() {
        val notes = NotesImport.parse(
            file(
                patches = """[{"address":"0x30","original":"00","patched":"1f"},""" +
                    """{"address":"0x41","original":"0000","patched":"1f1f"},""" +
                    """{"address":"0x50","original":"00","patched":"2a"},""" +
                    """{"kind":"hbc-string","id":4,"text":"hello"}]"""
            )
        )
        val plan = NotesImport.plan(
            notes,
            known = true,
            renames = listOf(RenameRecord(key, 0x10, "check"), RenameRecord(key, 0x20, "mine")),
            bookmarks = listOf(BookmarkRecord(fileKey = key, address = 0x10, name = "check", note = "old")),
            journal = listOf(
                JournalRecord(fileKey = key, address = 0x30, kind = "quick", original = byteArrayOf(0), patched = byteArrayOf(0x1f)),
                JournalRecord(fileKey = key, address = 0x40, kind = "hex", original = byteArrayOf(0, 0), patched = byteArrayOf(9, 9))
            )
        )
        assertTrue(plan.newNames.isEmpty())
        assertEquals(listOf(NoteChange(0x20, "mine", "verify")), plan.changedNames)
        assertEquals(listOf(NoteChange(0x10, "old", "looks at the signature")), plan.changedNotes)
        assertEquals(
            listOf(
                ImportedPatch.Bytes(0x50, byteArrayOf(0), byteArrayOf(0x2a)),
                ImportedPatch.Hermes(HermesEdit(HermesEdit.Kind.STRING, 4, "hello"))
            ),
            plan.newPatches
        )
        assertEquals("0x41..0x42 overlaps the patch at 0x40", 1, plan.skippedPatches.size)
        assertEquals("the name at 0x10 and the patch at 0x30", 2, plan.unchanged)
        assertFalse(plan.empty)

        val (title, text, button) = importWording(plan)
        assertEquals("Import notes for libx.so?", title)
        assertEquals("Merge", button)
        assertTrue(text, text.contains("Adds 2 new patches."))
        assertTrue(text, text.contains("0x20  mine → verify"))
        assertTrue(text, text.contains("Leaves out 1 patch"))
    }

    @Test
    fun `a file not in the workspace gets everything, and an import twice changes nothing`() {
        val notes = NotesImport.parse(file())
        val fresh = NotesImport.plan(notes, known = false, emptyList(), emptyList(), emptyList())
        assertEquals(2, fresh.newNames.size)
        assertEquals(1, fresh.newBookmarks.size)
        assertEquals(2, fresh.newPatches.size)
        assertTrue(importWording(fresh).second.startsWith("libx.so is not in Recent Files."))

        val again = NotesImport.plan(
            notes,
            known = true,
            renames = notes.names.map { RenameRecord(key, it.address, it.name) },
            bookmarks = notes.bookmarks.map { BookmarkRecord(fileKey = key, address = it.address, name = it.name, note = it.note) },
            journal = listOf(
                JournalRecord(fileKey = key, address = 0x30, kind = "import", original = byteArrayOf(0), patched = byteArrayOf(0x1f)),
                HermesEdits.record(key, HermesEdit(HermesEdit.Kind.STRING, 4, "hello"))!!
            )
        )
        assertTrue(again.empty)
        assertEquals(5, again.unchanged)
    }

    @Test
    fun `variables come and go with the notes, and a file without them still reads`() {
        val text = file().removeSuffix("}") +
            ""","variables":[{"function":"0x10","variable":"iVar1","name":"len","type":"size_t"},""" +
            """{"function":"0x10","variable":"param_1","name":"ctx","type":""}]}"""
        val notes = NotesImport.parse(text)
        assertEquals(VariableRecord(key, 0x10, "iVar1", "len", "size_t"), notes.variables.first())
        val plan = NotesImport.plan(
            notes, known = true, emptyList(), emptyList(), emptyList(),
            variables = listOf(VariableRecord(key, 0x10, "param_1", "ctx", ""), VariableRecord(key, 0x10, "iVar1", "n", ""))
        )
        assertEquals("iVar1 is named differently here", listOf("len"), plan.newVariables.map { it.name })
        assertTrue(importWording(plan).second, importWording(plan).second.contains("1 named variable"))
        assertTrue(NotesImport.parse(file()).variables.isEmpty())
        assertThrows(IllegalArgumentException::class.java) {
            NotesImport.parse(file().removeSuffix("}") + ""","variables":[{"function":"0x10","variable":"","name":"a"}]}""")
        }
    }
}
