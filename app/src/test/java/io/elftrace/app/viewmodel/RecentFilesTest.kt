package io.elftrace.app.viewmodel

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.google.gson.JsonParser
import io.elftrace.app.core.InputCache
import io.elftrace.app.core.InputShelf
import io.elftrace.app.core.db.KIND_HERMES
import io.elftrace.app.core.db.MIGRATION_1_2
import io.elftrace.app.core.db.MIGRATION_2_3
import io.elftrace.app.core.db.MIGRATION_3_4
import io.elftrace.app.core.db.WorkspaceDatabase
import io.elftrace.app.core.db.WorkspaceStore
import java.io.File
import java.util.zip.GZIPInputStream
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/** The remembered files against a real database and real copies. */
@RunWith(RobolectricTestRunner::class)
class RecentFilesTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val db = Room.inMemoryDatabaseBuilder(context, WorkspaceDatabase::class.java).build()
    private val store = WorkspaceStore(db)
    private val inputs = File(context.cacheDir, "inputs")
    private val pinned = File(context.filesDir, "pinned")
    private val scripts = File(context.filesDir, "il2cpp")
    private val shelf = InputShelf(inputs, pinned, scripts)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @Volatile private var open = ""

    @Volatile private var used = emptySet<String>()

    @Volatile private var reopened = 0
    private val exports = mutableMapOf<String, String>()
    private val recent = RecentFiles(
        scope, store, shelf, Dispatchers.IO,
        openKey = { open }, inUse = { used }, reopen = { reopened++ },
        publish = { name, bytes -> exports[name] = String(bytes); "Download/$name" }
    )

    @After
    fun close() {
        scope.cancel()
        store.close()
        inputs.deleteRecursively()
        pinned.deleteRecursively()
        scripts.deleteRecursively()
    }

    /** Opens a file the way the app does: a copy, then a session. */
    private suspend fun opened(name: String, kind: String = "elf"): String {
        val copy = InputCache.store(context, "bytes of $name".byteInputStream(), name)
        val key = WorkspaceStore.fileKey(copy)
        store.touchSession(key, copy.path, name, kind, copy.length(), shelf.scriptKeys())
        Thread.sleep(3)
        return key
    }

    private suspend fun until(what: (RecentFilesState) -> Boolean): RecentFilesState =
        withTimeout(10_000) { recent.state.first(what) }

    private suspend fun file(key: String): RecentFile {
        recent.refresh()
        return recent.state.value.files.first { it.session.fileKey == key }
    }

    @Test
    fun `a file with notes outlives the last few`() = runBlocking {
        val named = opened("named.so")
        store.saveRename(named, 0x10, "check")
        val marked = opened("marked.so")
        store.addBookmark(marked, 0x20, "main")
        val patched = opened("patched.so")
        store.appendJournal(patched, 0x30, "quick", byteArrayOf(1), byteArrayOf(2))
        val plain = opened("plain.so")
        repeat(6) { opened("other$it.so") }
        recent.refresh()
        val state = recent.state.value
        val keys = state.files.map { it.session.fileKey }
        assertTrue(keys.containsAll(listOf(named, marked, patched)))
        assertFalse(plain in keys)
        assertEquals("check", store.renames(named).single().name)
        assertEquals(5, state.row.size)
        assertFalse("its copy was pruned", state.files.first { it.session.fileKey == named }.hasCopy)
    }

    @Test
    fun `the script of a Unity library is kept until it is cleared`() = runBlocking {
        val unity = opened("libil2cpp.so")
        val json = File(context.cacheDir, "script.json").apply { writeText("first") }
        shelf.keepScript(unity, json)
        json.writeText("""{"ScriptMethod":[]}""")
        shelf.keepScript(unity, json)
        json.delete()
        repeat(6) { opened("other$it.so") }
        recent.refresh()
        recent.freeSpace()
        until { it.usage.freeable == 0L }

        assertTrue(file(unity).hasScript)
        assertFalse(file(opened("plain.so")).hasScript)
        val kept = shelf.script(unity)!!
        assertEquals("""{"ScriptMethod":[]}""", GZIPInputStream(kept.inputStream()).reader().readText())
        assertEquals(listOf(kept.name), scripts.list()!!.toList())

        store.saveRename(unity, 0x10, "mine")
        open = unity
        recent.clear(file(unity), NoteKind.SCRIPT)
        until { state -> state.files.none { it.hasScript } }
        assertEquals(1, reopened)
        assertEquals(1, file(unity).notes.renames)
        assertNull(shelf.script(unity))
    }

    @Test
    fun `removing a library removes its script`() = runBlocking {
        val key = opened("libil2cpp.so")
        val json = File(context.cacheDir, "script.json").apply { writeText("{}") }
        shelf.keepScript(key, json)
        json.delete()
        recent.remove(file(key))
        until { it.files.isEmpty() }
        assertEquals(0, scripts.list()!!.size)
    }

    @Test
    fun `a missing copy costs no notes`() = runBlocking {
        val key = opened("a.so")
        store.saveRename(key, 0x10, "check")
        inputs.deleteRecursively()
        val lost = file(key)
        assertFalse(lost.hasCopy)
        assertNull(recent.locate(lost.session))
        assertEquals(1, store.renames(key).size)
        assertEquals(key, opened("a.so"))
        assertNotNull(recent.locate(file(key).session))
        assertEquals(1, file(key).notes.renames)
    }

    @Test
    fun `a copy with other content is not opened`() = runBlocking {
        val key = opened("a.so")
        val session = file(key).session
        File(session.path).writeText("something else")
        assertNull(recent.locate(session))
    }

    @Test
    fun `a pinned file keeps its copy`() = runBlocking {
        val key = opened("a.so")
        recent.togglePin(file(key))
        until { it.files.any { file -> file.session.pinned } }
        repeat(7) { opened("other$it.so") }
        inputs.deleteRecursively()
        val kept = file(key)
        assertTrue(kept.hasCopy)
        assertEquals(key, recent.state.value.row.first().fileKey)
        assertEquals(pinned, recent.locate(kept.session)?.parentFile)

        // Opened now from the kept copy: unpinning must not move it away.
        used = setOf(recent.locate(kept.session)!!.path)
        recent.togglePin(kept)
        until { state -> state.files.none { it.session.pinned } }
        assertTrue(File(used.single()).exists())
        used = emptySet()
        assertTrue(file(key).hasCopy)
        assertEquals(0, pinned.list().orEmpty().size)
    }

    @Test
    fun `a file without a copy cannot be pinned`() = runBlocking {
        val key = opened("a.so")
        inputs.deleteRecursively()
        recent.togglePin(file(key))
        assertTrue(until { it.message != null }.failed)
        assertFalse(file(key).session.pinned)
    }

    @Test
    fun `space comes back except for the open and the pinned file`() = runBlocking {
        val open = opened("open.so")
        used = setOf(file(open).session.path)
        val keep = opened("keep.so")
        recent.togglePin(file(keep))
        until { it.files.any { file -> file.session.pinned } }
        val other = opened("other.so")
        recent.refresh()
        recent.freeSpace()
        until { it.usage.freeable == 0L }
        assertTrue(file(open).hasCopy)
        assertTrue(file(keep).hasCopy)
        assertFalse(file(other).hasCopy)
    }

    @Test
    fun `clearing one kind leaves the others and reopens the open file`() = runBlocking {
        val key = opened("a.so")
        store.saveRename(key, 0x10, "check")
        store.addBookmark(key, 0x20, "main")
        open = key
        recent.clear(file(key), NoteKind.NAMES)
        until { it.files.single().notes.renames == 0 }
        assertEquals(1, file(key).notes.bookmarks)
        assertEquals(1, reopened)
        recent.remove(file(key))
        assertTrue(until { it.message != null }.failed)
        open = ""
        recent.remove(file(key))
        until { it.files.isEmpty() }
        assertEquals(0, store.bookmarks(key).size)
        assertEquals(0, inputs.list().orEmpty().size)
    }

    @Test
    fun `a name of one's own survives opening the file again`() = runBlocking {
        val key = opened("index.android.bundle", KIND_HERMES)
        recent.rename(file(key), "  Shop 4.2 ")
        until { it.files.single().session.label.isNotEmpty() }
        opened("index.android.bundle", KIND_HERMES)
        assertEquals("Shop 4.2", file(key).session.title)
        assertEquals(KIND_HERMES, file(key).session.kind)
        recent.rename(file(key), "index.android.bundle")
        until { it.files.single().session.label.isEmpty() }
        Unit
    }

    @Test
    fun `notes are exported as JSON`() = runBlocking {
        val key = opened("a.so")
        store.saveRename(key, 0x1c4b0, "a<b>")
        store.appendJournal(key, 0x30, "quick", byteArrayOf(1, -1), byteArrayOf(2, 3))
        recent.export(file(key))
        assertEquals("Saved to Download/a.so.notes.json", until { it.message != null }.message)
        val json = JsonParser.parseString(exports.getValue("a.so.notes.json")).asJsonObject
        assertEquals(key, json["sha256"].asString)
        val name = json["names"].asJsonArray.single().asJsonObject
        assertEquals("0x1c4b0", name["address"].asString)
        assertEquals("a<b>", name["name"].asString)
        assertEquals("01ff", json["patches"].asJsonArray.single().asJsonObject["original"].asString)
    }

    @Test
    fun `a note stays with its bookmark`() = runBlocking {
        val key = opened("a.so")
        store.addBookmark(key, 0x10, "start")
        store.setNote(key, 0x10, "the entry")
        store.setNote(key, 0x20, "no bookmark here")
        assertEquals(listOf(0x10L to "the entry"), store.bookmarks(key).map { it.address to it.note })
    }

    @Test
    fun `the edits of a bundle are exported as text`() = runBlocking {
        val key = opened("a.hbc", KIND_HERMES)
        val edits = HermesEdits(store).also { it.restore(key) { null } }
        edits.record(HermesEdit(HermesEdit.Kind.STRING, 2, "earth"))
        recent.export(file(key))
        until { it.message != null }
        val patch = JsonParser.parseString(exports.getValue("a.hbc.notes.json")).asJsonObject["patches"]
        assertEquals("""[{"kind":"hbc-string","id":2,"text":"earth"}]""", patch.toString())
    }

    @Test
    fun `an exported file imports into another workspace and the open file reloads`() = runBlocking {
        val key = opened("a.so")
        store.saveRename(key, 0x10, "check")
        store.addBookmark(key, 0x10, "check", "the signature test")
        store.appendJournal(key, 0x30, "quick", byteArrayOf(1, -1), byteArrayOf(2, 3))
        recent.export(file(key))
        until { it.message != null }
        val exported = exports.getValue("a.so.notes.json").toByteArray()

        // A fresh phone: the file is not known yet.
        store.forgetSession(key)
        recent.previewImport(exported)
        val question = until { it.question != null }.question as RecentQuestion.Import
        assertFalse(question.plan.known)
        recent.import(question.plan)
        val done = until { it.message?.startsWith("Imported") == true }
        assertEquals("Imported into a.so. Open the file to use them", done.message)
        assertEquals(listOf(0x10L to "check"), store.renames(key).map { it.address to it.name })
        assertEquals(listOf("the signature test"), store.bookmarks(key).map { it.note })
        val patch = store.journal(key).single()
        assertEquals(0x30L, patch.address)
        assertTrue(patch.patched.contentEquals(byteArrayOf(2, 3)))
        assertEquals("the path is learned when the file is opened", "", store.session(key)!!.path)

        // The same file again finds nothing new.
        open = key
        recent.previewImport(exported)
        assertEquals(
            "Everything in this notes file is here already",
            until { it.message?.startsWith("Everything") == true }.message
        )

        // A changed name merges, and the open file is opened again to show it.
        val renamed = String(exported).replace("\"check\"", "\"verify_sig\"").toByteArray()
        recent.previewImport(renamed)
        val change = until { it.question != null }.question as RecentQuestion.Import
        assertEquals(listOf(NoteChange(0x10, "check", "verify_sig")), change.plan.changedNames)
        val before = reopened
        recent.import(change.plan)
        until { it.message == "Imported into a.so" }
        assertEquals("verify_sig", store.renames(key).single().name)
        assertEquals(before + 1, reopened)

        recent.previewImport("{}".toByteArray())
        assertEquals("This is not a notes file from ELFTrace", until { it.failed }.message)
        Unit
    }

    @Test
    fun `the notes of an older version are kept`() = runBlocking {
        val file = context.getDatabasePath("old.db").also { it.parentFile?.mkdirs() }
        android.database.sqlite.SQLiteDatabase.openOrCreateDatabase(file, null).use { old ->
            old.execSQL("CREATE TABLE `sessions` (`fileKey` TEXT NOT NULL, `path` TEXT NOT NULL, `displayName` TEXT NOT NULL, `lastOpened` INTEGER NOT NULL, `lastAddress` INTEGER NOT NULL, `lastName` TEXT NOT NULL, PRIMARY KEY(`fileKey`))")
            old.execSQL("CREATE TABLE `renames` (`fileKey` TEXT NOT NULL, `address` INTEGER NOT NULL, `name` TEXT NOT NULL, PRIMARY KEY(`fileKey`, `address`))")
            old.execSQL("CREATE TABLE `bookmarks` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `fileKey` TEXT NOT NULL, `address` INTEGER NOT NULL, `name` TEXT NOT NULL, `note` TEXT NOT NULL, `created` INTEGER NOT NULL)")
            old.execSQL("CREATE TABLE `journal` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `fileKey` TEXT NOT NULL, `address` INTEGER NOT NULL, `kind` TEXT NOT NULL, `original` BLOB NOT NULL, `patched` BLOB NOT NULL, `created` INTEGER NOT NULL)")
            old.execSQL("INSERT INTO sessions VALUES ('k', '/x/a.so', 'a.so', 5, 16, 'main')")
            old.execSQL("INSERT INTO renames VALUES ('k', 16, 'check')")
            old.version = 1
        }
        val migrated = Room.databaseBuilder(context, WorkspaceDatabase::class.java, "old.db")
            .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4).build()
        val notes = migrated.dao().files().single()
        assertEquals(1, notes.renames)
        assertEquals("a.so", notes.session.title)
        assertEquals(16L, notes.session.lastAddress)
        assertFalse(notes.session.pinned)
        // The table 4.1 added is there and counts with the names.
        migrated.dao().saveVariable(io.elftrace.app.core.db.VariableRecord("k", 16, "iVar1", "len", "size_t"))
        assertEquals(2, migrated.dao().files().single().renames)
        // So is the table of emulator runs, and it keeps the newest 10 of a function.
        repeat(12) {
            migrated.dao().addRun(io.elftrace.app.core.db.RunRecord(fileKey = "k", function = 16, form = "{}", report = "{\"return_value\":$it}"))
        }
        migrated.dao().keepNewestRuns("k", 16)
        val runs = migrated.dao().runs("k")
        assertEquals(10, runs.size)
        assertEquals("{\"return_value\":11}", runs.first().report)
        migrated.close()
        context.deleteDatabase("old.db")
        Unit
    }
}
