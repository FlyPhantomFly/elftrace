package io.elftrace.app.viewmodel

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import io.elftrace.app.core.db.BookmarkRecord
import io.elftrace.app.core.db.RenameRecord
import io.elftrace.app.core.db.WorkspaceDatabase
import io.elftrace.app.core.db.WorkspaceStore
import io.elftrace.app.core.models.BuildDiffReport
import io.elftrace.app.core.models.DiffFunction
import io.elftrace.app.core.models.DiffFunctionRef
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/** Carrying names and bookmarks from one build of a library to the next. */
@RunWith(RobolectricTestRunner::class)
class CarryOverTest {
    private val old = "o".repeat(64)
    private val new = "n".repeat(64)

    private fun ref(address: Long, name: String, size: Long = 0x40) =
        DiffFunctionRef(address = "0x" + address.toString(16), name = name, size = size)

    /** check moved by 0x100 unchanged; verify changed a little; parse barely alike; gone has no partner. */
    private val report = BuildDiffReport(
        functions = listOf(
            DiffFunction(status = "unchanged", matchReason = "body", similarity = 1.0, old = ref(0x1000, "sub_1000"), new = ref(0x1100, "sub_1100")),
            DiffFunction(status = "changed", matchReason = "similarity", similarity = 0.92, old = ref(0x2000, "sub_2000"), new = ref(0x2200, "sub_2200")),
            DiffFunction(status = "changed", matchReason = "similarity", similarity = 0.55, old = ref(0x3000, "sub_3000"), new = ref(0x3300, "sub_3300")),
            DiffFunction(status = "removed", old = ref(0x4000, "sub_4000"))
        )
    )

    @Test
    fun `matches carry their confidence, and bookmarks follow their function`() {
        val plan = CarryOverPlanner.plan(
            report,
            renames = listOf(
                RenameRecord(old, 0x1000, "check"),
                RenameRecord(old, 0x2000, "verify"),
                RenameRecord(old, 0x3000, "parse"),
                RenameRecord(old, 0x4000, "gone"),
                RenameRecord(old, 0x9000, "nowhere")
            ),
            bookmarks = listOf(
                BookmarkRecord(fileKey = old, address = 0x1010, name = "inside check", note = "the compare"),
                BookmarkRecord(fileKey = old, address = 0x2010, name = "inside verify")
            ),
            patches = 3,
            openRenames = emptyList(),
            openBookmarks = emptyList()
        )
        val byName = plan.matches.associateBy { it.name }
        assertEquals(0x1100L, byName.getValue("check").newAddress)
        assertEquals(Confidence.HIGH, byName.getValue("check").confidence)
        assertEquals(Confidence.MEDIUM, byName.getValue("verify").confidence)
        assertEquals(Confidence.LOW, byName.getValue("parse").confidence)
        val unchangedMark = byName.getValue("inside check")
        assertEquals("an unchanged function keeps the offset", 0x1110L, unchangedMark.newAddress)
        assertEquals("the compare", unchangedMark.note)
        val changedMark = byName.getValue("inside verify")
        assertEquals("a changed function gets it at its start", 0x2200L, changedMark.newAddress)
        assertTrue(changedMark.movedToStart)
        assertEquals("gone and nowhere", 2, plan.unmatched)
        assertEquals(3, plan.patches)
        assertEquals("surest first", Confidence.HIGH, plan.matches.first().confidence)
    }

    @Test
    fun `what the open build already has is not offered again`() {
        val plan = CarryOverPlanner.plan(
            report,
            renames = listOf(RenameRecord(old, 0x1000, "check")),
            bookmarks = listOf(BookmarkRecord(fileKey = old, address = 0x2000, name = "verify")),
            patches = 0,
            openRenames = listOf(RenameRecord(new, 0x1100, "check")),
            openBookmarks = listOf(BookmarkRecord(fileKey = new, address = 0x2200, name = "verify"))
        )
        assertTrue(plan.matches.isEmpty())
        assertEquals(2, plan.already)
    }

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val db = Room.inMemoryDatabaseBuilder(context, WorkspaceDatabase::class.java).build()
    private val store = WorkspaceStore(db)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var reopened = 0
    private val copy = File(context.cacheDir, "old.so").apply { writeText("old build") }
    private var compared: String? = null
    private val carry = CarryOver(
        scope, store, Dispatchers.IO,
        openKey = { new }, openName = { "libx.so" },
        compare = { compared = it; report },
        locate = { copy }, reopen = { reopened++ }
    )

    @After
    fun close() {
        scope.cancel()
        store.close()
        copy.delete()
    }

    private suspend fun until(what: (CarryOverState) -> Boolean) = withTimeout(10_000) { carry.state.first(what) }

    @Test
    fun `an earlier build of the same name is offered, compared and carried over`() = runBlocking {
        store.touchSession(old, "/x/libx.so", "libx.so")
        store.saveRename(old, 0x1000, "check")
        store.saveRename(old, 0x3000, "parse")
        store.addBookmark(old, 0x1010, "inside check", "the compare")
        store.touchSession(new, "/y/libx.so", "libx.so")

        carry.suggest()
        val offer = until { it is CarryOverState.Offer } as CarryOverState.Offer
        assertEquals(old, offer.from.fileKey)

        carry.start(offer.from)
        val ready = until { it is CarryOverState.Ready } as CarryOverState.Ready
        assertEquals(copy.path, compared)
        assertEquals("the unsure match starts unchosen", 2, ready.chosen.size)
        carry.apply()
        val done = until { it is CarryOverState.Done } as CarryOverState.Done
        assertEquals("Carried over 1 name and 1 bookmark from libx.so", done.message)
        assertEquals(listOf(0x1100L to "check"), store.renames(new).map { it.address to it.name })
        assertEquals(listOf(0x1110L to "the compare"), store.bookmarks(new).map { it.address to it.note })
        assertEquals(1, reopened)

        // Once the open build has notes, nothing is offered.
        carry.dismiss()
        carry.suggest()
        Thread.sleep(300)
        assertEquals(CarryOverState.Hidden, carry.state.value)
    }

    @Test
    fun `a failed comparison says why`() = runBlocking {
        val failing = CarryOver(
            scope, store, Dispatchers.IO, { new }, { "libx.so" },
            compare = { BuildDiffReport(error = "the two builds are for different architectures: arm64 vs x86_64") },
            locate = { copy }, reopen = {}
        )
        store.touchSession(old, "/x/libx.so", "libx.so")
        failing.start(store.session(old)!!)
        val failed = withTimeout(10_000) { failing.state.first { it is CarryOverState.Failed } } as CarryOverState.Failed
        assertEquals("the two builds are for different architectures: arm64 vs x86_64", failed.message)
    }
}
