package io.elftrace.app.viewmodel

import java.util.Collections
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The analyses' state against an engine that records what it is asked. */
class InsightsTest {
    // Copied on write: the engine's threads add to it while a wait counts it.
    private val asked: MutableList<Pair<String, String>> = CopyOnWriteArrayList()
    private val canceled: MutableSet<Long> = Collections.synchronizedSet(mutableSetOf())
    private val nopped: MutableList<List<Long>> = Collections.synchronizedList(mutableListOf())
    private val refused = mutableSetOf<Long>()

    @Volatile private var reply: (String, String) -> String = { kind, _ -> answer(kind) }

    @Volatile private var onNop: () -> Unit = {}

    private val engine = object : AnalysisEngine {
        private var tokens = 0L

        override fun analyze(kind: String, args: String, token: Long): String {
            asked += kind to args
            return reply(kind, args)
        }

        override suspend fun nop(addresses: List<Long>): List<Long> {
            nopped += addresses
            onNop()
            return addresses.filter { it !in refused }
        }

        override fun newToken(kind: String) = ++tokens

        override fun cancel(token: Long) {
            canceled += token
        }
    }

    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val io = Executors.newCachedThreadPool().asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + main)
    private val insights = Insights(scope, engine, io)

    @After
    fun stop() {
        scope.cancel()
        main.close()
        io.close()
    }

    private fun answer(kind: String) = when (kind) {
        "listing" -> """{"instructions":[{"address":4096,"mnemonic":"ret"}],"next":8192}"""
        "clones" -> """[{"fingerprint":"a","members":[1,2],"names":["f","g"],"size":2}]"""
        "radar" -> """{"radar_score":40,"total_findings":0,"findings":[]}"""
        "deobf" ->
            """{"patterns":[{"address":1,"patchable":true,"safe":true},
                {"address":2,"patchable":true,"safe":false},
                {"address":3,"patchable":false,"safe":false}]}"""
        else -> "{}"
    }

    /** Runs [block] where the screens would call from. */
    private fun <T> onMain(block: () -> T): T = runBlocking(main) { block() }

    private fun await(what: String, condition: () -> Boolean) {
        val end = System.currentTimeMillis() + 5_000
        while (!onMain(condition)) {
            check(System.currentTimeMillis() < end) { "timed out waiting for $what" }
            Thread.sleep(2)
        }
    }

    private fun <T : Any> awaitDone(analysis: Analysis<T>): T {
        await("an answer") { analysis.state.value is Load.Done }
        return onMain { analysis.value!! }
    }

    @Test
    fun `an answer is asked for once and kept`() {
        onMain { insights.radar.load() }
        assertEquals(40, awaitDone(insights.radar).radar_score)
        onMain { insights.radar.load() }
        assertEquals(1, asked.size)
        onMain { insights.clones.load() }
        assertEquals(listOf("f", "g"), awaitDone(insights.clones).single().names)
    }

    @Test
    fun `an engine error and a broken reply are shown as failures`() {
        reply = { _, _ -> """{"error":"not an ELF file"}""" }
        onMain { insights.radar.load() }
        await("a failure") { insights.radar.state.value is Load.Failed }
        assertEquals("not an ELF file", (insights.radar.state.value as Load.Failed).message)

        reply = { _, _ -> "not json" }
        onMain { insights.radar.load() }
        await("a second failure") { asked.size == 2 && insights.radar.state.value is Load.Failed }

        reply = { kind, _ -> answer(kind) }
        onMain { insights.radar.load() }
        awaitDone(insights.radar)
    }

    @Test
    fun `a newer question cancels the one before and drops its answer`() {
        val release = CountDownLatch(1)
        val entered = CountDownLatch(1)
        reply = { _, args ->
            if (args == "first") {
                entered.countDown()
                release.await(5, TimeUnit.SECONDS)
                """{"status":"old"}"""
            } else {
                """{"status":"new"}"""
            }
        }
        onMain { insights.decoder.run("first") }
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        onMain { insights.decoder.run("second") }
        assertEquals("new", awaitDone(insights.decoder).status)
        assertEquals(setOf(1L), canceled.toSet())
        release.countDown()
        Thread.sleep(50)
        assertEquals("new", onMain { insights.decoder.value!!.status })
    }

    @Test
    fun `closing the file cancels what runs and forgets the rest`() {
        onMain { insights.openListing(8192) }
        awaitDone(insights.listing)
        val release = CountDownLatch(1)
        reply = { kind, _ ->
            release.await(5, TimeUnit.SECONDS)
            answer(kind)
        }
        onMain { insights.clones.load() }
        onMain { insights.close() }
        release.countDown()
        Thread.sleep(50)
        assertEquals(Load.Idle, insights.clones.state.value)
        assertEquals(Load.Idle, insights.listing.state.value)
        assertEquals(0L, insights.listingFrom.value)
        assertTrue(insights.listingHistory.value.isEmpty())
        assertTrue(2L in canceled)
    }

    @Test
    fun `the listing pages forward and back`() {
        onMain { insights.loadListing() }
        assertEquals(8192L, awaitDone(insights.listing).next)
        onMain { insights.openListing(8192) }
        awaitDone(insights.listing)
        assertEquals("""{"from":8192,"max_rows":4000}""", asked.last().second)
        assertEquals(listOf(0L), insights.listingHistory.value)
        // The page shown is not asked for again.
        onMain { insights.openListing(8192) }
        assertEquals(2, asked.size)
        onMain { insights.previousListing() }
        awaitDone(insights.listing)
        assertEquals(0L, insights.listingFrom.value)
        assertTrue(insights.listingHistory.value.isEmpty())
    }

    @Test
    fun `a changed file refreshes the page and drops the other answers`() {
        onMain {
            insights.loadListing()
            insights.radar.load()
        }
        awaitDone(insights.listing)
        awaitDone(insights.radar)
        val release = CountDownLatch(1)
        reply = { kind, _ ->
            release.await(5, TimeUnit.SECONDS)
            answer(kind)
        }
        onMain { insights.codeChanged() }
        // The old page stays up while the new one is read.
        assertTrue(insights.listing.state.value is Load.Done)
        assertEquals(Load.Idle, insights.radar.state.value)
        assertFalse("nothing was scanned, so nothing is stale", insights.deobfStale.value)
        release.countDown()
        await("the refresh") { asked.count { it.first == "listing" } == 2 }
    }

    @Test
    fun `auto patch takes only the safe findings and does not make the scan stale`() {
        onNop = { insights.codeChanged() }
        onMain { insights.scanDeobf(autoPatch = true) }
        await("the patch") { insights.patched.value.isNotEmpty() }
        assertEquals(listOf(listOf(1L)), nopped.toList())
        assertEquals(setOf(1L), insights.patched.value)
        assertFalse(insights.deobfStale.value)

        var done = -1
        refused += 3L
        onMain { insights.patchFindings(listOf(1L, 2L, 3L)) { done = it } }
        await("the second patch") { done >= 0 }
        assertEquals("1 is patched already and 3 is refused", 1, done)
        assertEquals(listOf(2L, 3L), nopped.last())

        onMain { insights.undone(1L) }
        assertEquals(setOf(2L), insights.patched.value)
        onNop = {}
        onMain { insights.codeChanged() }
        assertTrue("a change from elsewhere", insights.deobfStale.value)
    }

    @Test
    fun `a scan without auto patch changes nothing`() {
        onMain { insights.scanDeobf(autoPatch = false) }
        assertEquals(3, awaitDone(insights.deobf).patterns.size)
        assertTrue(nopped.isEmpty())
        assertNull(insights.listing.value)
    }
}
