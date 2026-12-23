package io.elftrace.app.viewmodel

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import io.elftrace.app.core.db.KIND_HERMES
import io.elftrace.app.core.db.WorkspaceDatabase
import io.elftrace.app.core.db.WorkspaceStore
import kotlin.random.Random
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/** The edits of a bundle against a real database; the bundle is the list of edits it was given. */
@RunWith(RobolectricTestRunner::class)
class HermesEditsTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val store = WorkspaceStore(Room.inMemoryDatabaseBuilder(context, WorkspaceDatabase::class.java).build())

    private val hello = HermesEdit(HermesEdit.Kind.STRING, 2, "héllo\u0000 \uD83D\uDE00")
    private val body = HermesEdit(HermesEdit.Kind.FUNCTION, 7, "LoadConstNull r0\nRet r0\n")
    private val again = HermesEdit(HermesEdit.Kind.STRING, 2, "third")

    @After
    fun close() = store.close()

    private suspend fun edited(vararg edits: HermesEdit) = HermesEdits(store).also { log ->
        store.touchSession(KEY, "/x/a.hbc", "a.hbc", KIND_HERMES, 1)
        log.restore(KEY) { null }
        edits.forEach { log.record(it) }
    }

    @Test
    fun `edits come back in order when the bundle is opened again`() = runBlocking {
        edited(hello, body, again)
        val bundle = mutableListOf<HermesEdit>()
        val log = HermesEdits(store)
        val replay = log.restore(KEY) { bundle += it; null }
        assertEquals(listOf(hello, body, again), bundle)
        assertEquals(HermesReplay(applied = 3, refused = 0), replay)
        assertEquals(HermesEditCount(total = 3), log.count)
        assertEquals("another file has none", 0, HermesEdits(store).restore("other") { null }.applied)
    }

    @Test
    fun `undo makes every edit but the last and forgets that one`() = runBlocking {
        edited(hello, body, again)
        val log = HermesEdits(store).also { it.restore(KEY) { null } }
        val bundle = mutableListOf<HermesEdit>()
        assertNull(log.undo { bundle += it; null })
        assertEquals(listOf(hello, body), bundle)
        assertEquals(2, log.count.total)
        assertEquals(2, HermesEdits(store).restore(KEY) { null }.applied)
        repeat(2) { assertNull(log.undo { null }) }
        assertEquals("There is nothing to undo", log.undo { null })
        assertTrue(store.journal(KEY).isEmpty())
    }

    @Test
    fun `an undo that cannot make an earlier edit again changes nothing`() = runBlocking {
        val log = edited(hello, body)
        assertEquals("An earlier edit could not be made again: no", log.undo { "no" })
        assertEquals(2, log.count.total)
        assertEquals(2, store.journal(KEY).size)
    }

    @Test
    fun `an edit the engine refuses is left out but stays in the workspace`() = runBlocking {
        edited(hello, body, again)
        val log = HermesEdits(store)
        assertEquals(HermesReplay(2, 1), log.restore(KEY) { edit -> "no".takeIf { edit == body } })
        val bundle = mutableListOf<HermesEdit>()
        log.undo { bundle += it; null }
        assertEquals(listOf(hello), bundle)
        assertEquals(listOf(hello, body), store.journal(KEY).map(HermesEdits::decode))
    }

    @Test
    fun `an edit too large for the workspace can still be undone, and says so`() = runBlocking {
        val noise = Random(1).nextBytes(2 * HermesEdits.MAX_STORED).joinToString("") { "%02x".format(it) }
        val log = edited(hello)
        log.record(HermesEdit(HermesEdit.Kind.FUNCTION, 1, noise))
        assertEquals(HermesEditCount(total = 2, unsaved = 1), log.count)
        assertEquals(1, store.journal(KEY).size)
        assertNull(log.undo { null })
        assertEquals(HermesEditCount(total = 1), log.count)
        assertEquals("the kept edit was not the one to go", 1, store.journal(KEY).size)
    }

    @Test
    fun `a large function that compresses well is kept`() = runBlocking {
        val large = HermesEdit(HermesEdit.Kind.FUNCTION, 1, "LoadConstUInt8 r0, 1\n".repeat(200_000))
        edited(large)
        var got: HermesEdit? = null
        HermesEdits(store).restore(KEY) { got = it; null }
        assertEquals(large, got)
    }

    @Test
    fun `a library's patch is not a Hermes edit`() = runBlocking {
        val log = edited()
        store.appendJournal(KEY, 0x10, "asm", byteArrayOf(1), byteArrayOf(2))
        assertEquals(HermesReplay(0, 1), log.restore(KEY) { null })
        assertNull(HermesEdits.decode(store.journal(KEY).single()))
    }

    private companion object {
        const val KEY = "key"
    }
}
