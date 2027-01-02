package io.elftrace.app.viewmodel

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import io.elftrace.app.core.DexPage
import io.elftrace.app.core.DexTarget
import io.elftrace.app.core.InputShelf
import io.elftrace.app.core.PackageEngine
import io.elftrace.app.core.ResourcePage
import io.elftrace.app.core.db.KIND_PACKAGE
import io.elftrace.app.core.db.WorkspaceDatabase
import io.elftrace.app.core.db.WorkspaceStore
import io.elftrace.app.core.models.DexClass
import io.elftrace.app.core.models.DexCode
import io.elftrace.app.core.models.DexEdit
import io.elftrace.app.core.models.DexEditPreview
import io.elftrace.app.core.models.DexReference
import io.elftrace.app.core.models.DexString
import io.elftrace.app.core.models.PackageComponent
import io.elftrace.app.core.models.PackageSummary
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/** Bytecode edits against a real database: they outlive the screen, and stay with the code they were made to. */
@RunWith(RobolectricTestRunner::class)
class DexEditsTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val store = WorkspaceStore(Room.inMemoryDatabaseBuilder(context, WorkspaceDatabase::class.java).build())
    private val edits = DexEdits(store)
    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + main)
    private val exports = mutableMapOf<String, String>()
    private val files = File(context.cacheDir, "dex-edits")

    /** The code of the package: DEX name to hash. */
    private var code = mapOf("classes.dex" to "aa", "classes2.dex" to "bb")
    private var name: String? = "com.example"
    private val unpacked = AtomicInteger()

    private val engine = object : PackageEngine {
        override fun summary(path: String) = PackageSummary(path = path, packageName = name)
        override fun open(paths: List<String>, token: Long): Long = unpacked.incrementAndGet().toLong()
        override fun close(session: Long) = Unit
        override fun hashes(session: Long, token: Long) = code
        override fun previewEdit(session: Long, edit: DexEdit, token: Long) = DexEditPreview(edit.dex)
        override fun writeEdits(session: Long, edits: List<DexEdit>, dir: String, token: Long) = io.elftrace.app.core.DexWriteFiles()
        override fun classes(session: Long, filter: String, offset: Int, token: Long) = DexPage(emptyList<DexClass>(), 0, false)
        override fun classDetail(session: Long, descriptor: String, token: Long) = DexClass()
        override fun strings(session: Long, filter: String, offset: Int, token: Long) = DexPage(emptyList<DexString>(), 0, false)
        override fun code(
            session: Long, descriptor: String, method: String, signature: String, offset: Int, token: Long
        ) = DexCode()
        override fun uses(session: Long, target: DexTarget, exact: Boolean, offset: Int, token: Long) =
            DexPage(emptyList<DexReference>(), 0, false)
        override fun components(path: String) = emptyList<PackageComponent>()
        override fun resources(paths: List<String>, filter: String, type: String?, offset: Int) =
            ResourcePage(DexPage(emptyList(), 0, false), emptyMap())
        override fun newToken() = 1L
        override fun cancel(token: Long) = Unit
    }

    private val licensed = DexEdit("classes2.dex", "LGate;", "licensed", "(I)Z", "return", value = "true")
    private val limit = DexEdit("classes.dex", "LGate;", "limit", "()I", "constant", at = 4, value = "9")
    private val source = ApkSource("Demo", listOf("/a.apk"))

    @After
    fun close() {
        scope.cancel()
        main.close()
        store.close()
        files.deleteRecursively()
    }

    /** A browser as a new run of the app has it. */
    private fun browser(from: ApkSource = source): PackageBrowser {
        val browser = PackageBrowser(scope, engine, Dispatchers.IO, kept = edits, paths = { it.paths })
        browser.on { setSource(from); open() }
        return browser
    }

    private fun PackageBrowser.on(action: PackageBrowser.() -> Unit) = runBlocking { withContext(main) { action() } }

    private fun PackageBrowser.until(what: (PackageUiState) -> Boolean) = runBlocking {
        withTimeout(10_000) { state.first(what) }
    }

    private fun PackageBrowser.keep(edit: DexEdit) {
        on { previewEdit(edit) }
        until { it.draft?.preview?.value != null }
        on { keepEdit() }
    }

    /** Waits until the workspace holds [count] edits for the key. */
    private fun stored(count: Int, key: String = DexEdits.keyOf("com.example")): List<KeptDexEdit> = runBlocking {
        withTimeout(10_000) {
            while (edits.load(key).size != count) Thread.sleep(5)
            edits.load(key)
        }
    }

    private fun recent(changed: (String) -> Unit = {}, installed: Boolean = true) = RecentFiles(
        scope, store, InputShelf(File(files, "a"), File(files, "b"), File(files, "c")), Dispatchers.IO,
        openKey = { "" }, inUse = { emptySet() }, reopen = {}, packageChanged = changed, installed = { installed },
        publish = { name, bytes -> exports[name] = String(bytes); "Download/$name" }
    )

    @Test
    fun `an edit is there again after the app was closed`() {
        val first = browser()
        first.keep(licensed)
        first.keep(limit)
        assertEquals(listOf(KeptDexEdit(licensed, "bb"), KeptDexEdit(limit, "aa")), stored(2))

        val again = browser()
        assertEquals(listOf(licensed, limit), again.until { it.edits.size == 2 }.edits)
        again.on { removeEdit(licensed) }
        stored(1)
        again.on { removeEdit(limit) }
        stored(0)
        assertNull("an app without edits is not listed", runBlocking { store.session(DexEdits.keyOf("com.example")) })
    }

    @Test
    fun `an app without kept edits is not unpacked for them`() {
        val fresh = browser()
        fresh.until { it.overview.value != null }
        Thread.sleep(100)
        assertEquals(0, unpacked.get())
    }

    @Test
    fun `edits stay with the version of the code they were made to`() {
        browser().keep(licensed)
        stored(1)
        code = mapOf("classes.dex" to "cc", "classes2.dex" to "dd")
        val updated = browser()
        val state = updated.until { it.otherEdits == 1 }
        assertTrue(state.edits.isEmpty())
        // A new edit goes beside the old one, which is still there for the old version.
        updated.keep(limit)
        assertEquals(listOf("bb", "cc"), stored(2).map { it.dexSha256 })
        // The same code under another file name, as after a reinstall with other splits.
        code = mapOf("base.apk!/classes7.dex" to "bb")
        assertEquals("base.apk!/classes7.dex", browser().until { it.edits.size == 1 }.edits.single().dex)
    }

    @Test
    fun `opening another package at once does not lose an edit`() {
        val first = browser()
        first.keep(licensed)
        first.on { setSource(ApkSource("Other", listOf("/b.apk"), packageName = "com.other")) }
        stored(1)
        assertTrue(first.state.value.edits.isEmpty())
    }

    @Test
    fun `code without a package name is known by its content`() {
        name = null
        browser().keep(licensed)
        val key = DexEdits.keyOf(listOf("bb", "aa"))
        stored(1, key)
        assertEquals(1, browser().until { it.edits.isNotEmpty() }.edits.size)
    }

    @Test
    fun `notes with edits are exported, cleared and imported again`() = runBlocking {
        browser().keep(licensed)
        val kept = stored(1).single()
        val changed = mutableListOf<String>()
        val recent = recent(changed = { changed += it })
        recent.refresh()
        val app = recent.state.value.files.single()
        assertEquals(KIND_PACKAGE, app.session.kind)
        assertEquals("com.example", app.session.path)
        assertTrue("an installed app opens", app.hasCopy)
        recent.export(app)
        withTimeout(10_000) { recent.state.first { it.message != null } }
        val text = exports.getValue("Demo.notes.json")
        val notes = NotesImport.parse(text)
        assertEquals("com.example", notes.packageName)
        assertEquals(listOf(ImportedPatch.Dex(kept)), notes.patches)

        recent.remove(app)
        stored(0)
        withTimeout(10_000) { recent.state.first { it.files.isEmpty() } }
        assertEquals(listOf(app.session.fileKey), changed)
        recent.previewImport(text.toByteArray())
        val asked = withTimeout(10_000) { recent.state.first { it.question is RecentQuestion.Import } }
        recent.import((asked.question as RecentQuestion.Import).plan)
        assertEquals(listOf(kept), stored(1))
        val back = withTimeout(10_000) { recent.state.first { it.files.isNotEmpty() } }.files.single()
        assertEquals(KIND_PACKAGE, back.session.kind)
        assertEquals(2, changed.size)
        val away = recent(installed = false)
        away.refresh()
        assertFalse(away.state.value.files.single().hasCopy)
    }

    @Test
    fun `an import neither repeats an edit nor replaces one of the user's`() {
        val mine = KeptDexEdit(licensed, "bb")
        val key = DexEdits.keyOf("com.example")
        val other = mine.copy(edit = licensed.copy(value = "false"))
        val elsewhere = other.copy(dexSha256 = "zz")
        val notes = ImportedNotes(
            "Demo", key, emptyList(), emptyList(), listOf(mine, other, elsewhere).map { ImportedPatch.Dex(it) },
            packageName = "com.example"
        )
        val plan = NotesImport.plan(notes, true, emptyList(), emptyList(), listOf(DexEdits.record(key, mine)))
        assertEquals(1, plan.unchanged)
        assertEquals(listOf(ImportedPatch.Dex(other)), plan.skippedPatches)
        assertEquals(listOf(ImportedPatch.Dex(elsewhere)), plan.newPatches)
    }

    @Test
    fun `clearing the edits elsewhere clears them on screen`() {
        val browser = browser()
        browser.keep(licensed)
        stored(1)
        runBlocking { store.clearJournal(DexEdits.keyOf("com.example")) }
        browser.on { editsChanged("something else") }
        assertEquals(1, browser.state.value.edits.size)
        browser.on { editsChanged(DexEdits.keyOf("com.example")) }
        assertTrue(browser.state.value.edits.isEmpty())
    }

    @Test
    fun `new edit kinds survive the journal`() {
        val edits = listOf(
            DexEdit("classes.dex", "LGate;", "limit", "()I", "body", smali = ".registers 1\nreturn v0"),
            DexEdit("classes.dex", "LGate;", "limit", "()I", "call", position = "returns", target = "LGate;->hook()V"),
            DexEdit("classes.dex", "LGate;", "", "", "add_field", smali = ".field public static X:I")
        )
        for (edit in edits) {
            val row = DexEdits.write(KeptDexEdit(edit, "aa"))
            assertEquals(KeptDexEdit(edit, "aa"), DexEdits.read(row))
        }
    }

    @Test
    fun `a broken row is left out`() {
        val good = DexEdits.write(KeptDexEdit(limit, "aa"))
        assertEquals(KeptDexEdit(limit, "aa"), DexEdits.read(good))
        for (part in listOf("at", "value", "class", "dex_sha256", "kind")) {
            assertNull(part, DexEdits.read(good.deepCopy().apply { remove(part) }))
        }
        assertNull(DexEdits.read(good.deepCopy().apply { addProperty("kind", "run") }))
    }
}
