package io.elftrace.app.viewmodel

import io.elftrace.app.core.CodeHit
import io.elftrace.app.core.CodeSearchBatch
import io.elftrace.app.core.CodeSearchEngine
import io.elftrace.app.core.CodeSearchException
import io.elftrace.app.core.CodeSearchQuery
import io.elftrace.app.core.SearchKind
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The code search's state against an engine with ten functions, one hit in each even one. */
class CodeSearchTest {
    private val opened: MutableSet<Long> = Collections.synchronizedSet(mutableSetOf())
    private val cancelled: MutableSet<Long> = Collections.synchronizedSet(mutableSetOf())
    private val asked: MutableList<Pair<Int, Int>> = Collections.synchronizedList(mutableListOf())

    @Volatile private var hold: CountDownLatch? = null

    @Volatile private var failure: String? = null

    @Volatile private var hitsEach = 1
    private var sessions = 0L

    private val engine = object : CodeSearchEngine {
        private var tokens = 0L

        override fun search(session: Long, query: CodeSearchQuery, from: Int, max: Int, token: Long): CodeSearchBatch {
            check(session in opened)
            asked += from to max
            failure?.let { throw CodeSearchException(it) }
            hold?.let { latch ->
                while (!latch.await(10, TimeUnit.MILLISECONDS)) {
                    if (token in cancelled) throw CodeSearchException("cancelled by the client")
                }
            }
            val end = minOf(TOTAL, from + max)
            val hits = (from until end).filter { it % 2 == 0 }.flatMap { f ->
                List(hitsEach) { CodeHit(0x1000L * f, "f$f", 0x1000L * f + 4 * it, "${query.text} $it") }
            }
            return CodeSearchBatch(hits, more = 0, next = end, total = TOTAL, done = end >= TOTAL)
        }

        override fun close(session: Long) {
            opened -= session
        }

        override fun newToken(): Long = ++tokens
        override fun cancel(token: Long) {
            cancelled += token
        }
    }

    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + main)
    private val search = CodeSearch(scope, engine, Dispatchers.IO) { (++sessions).also { opened += it } }
    private val state get() = search.state.value

    @After
    fun stop() {
        scope.cancel()
        main.close()
    }

    private fun act(block: CodeSearch.() -> Unit) = runBlocking { withContext(main) { search.block() } }

    private fun await(what: String, condition: () -> Boolean) {
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (!condition()) {
            check(System.nanoTime() < end) { "waiting for $what; state $state" }
            Thread.sleep(5)
        }
    }

    @Test
    fun `every function is searched in batches and the copy is freed`() {
        act { edit { it.copy(kind = SearchKind.Text, text = "  strcmp ", quick = false) } }
        act { start() }
        await("the search") { !state.running }
        assertEquals("strcmp", state.asked?.text)
        assertEquals(listOf("f0", "f2", "f4", "f6", "f8"), state.hits.map { it.name })
        assertEquals(10 to 10, state.searched to state.total)
        assertFalse(state.stopped)
        // Ghidra: two functions a call, so a slow search can be stopped between them.
        assertEquals(listOf(0 to 2, 2 to 2, 4 to 2, 6 to 2, 8 to 2), asked.toList())
        await("the copy to be freed") { opened.isEmpty() }
    }

    @Test
    fun `stop keeps the hits so far and a new search starts over`() {
        hold = CountDownLatch(1)
        act { edit { it.copy(text = "svc") } }
        act { start() }
        await("the first batch to be asked") { asked.isNotEmpty() }
        act { stop() }
        assertTrue(state.stopped)
        assertFalse(state.running)
        await("the engine to be told") { 1L in cancelled }
        await("the copy to be freed") { opened.isEmpty() }
        hold = null
        act { start() }
        await("the second search") { !state.running }
        assertFalse(state.stopped)
        assertEquals(5, state.hits.size)
    }

    @Test
    fun `too many hits stop the search and the rest are counted`() {
        hitsEach = 600
        // The quick decompiler takes eight functions a call: four with hits.
        act { edit { it.copy(kind = SearchKind.Text, text = "ret", quick = true) } }
        act { start() }
        await("the search") { !state.running }
        assertEquals(CodeSearch.MAX_HITS, state.hits.size)
        assertEquals(4 * 600 - CodeSearch.MAX_HITS, state.more)
        assertEquals(8, state.searched)
        assertTrue(state.stopped)
        assertEquals(listOf(0 to 8), asked.toList())
    }

    @Test
    fun `an error is shown, an empty question asks nothing and another file clears the hits`() {
        act { start() }
        assertNull(state.asked)
        failure = "'x' is not a number: write 42, -1 or 0x2a"
        act { edit { it.copy(kind = SearchKind.Constant, text = "x") } }
        act { start() }
        await("the error") { state.error != null }
        assertEquals(failure, state.error)
        failure = null
        act { start() }
        await("the search") { !state.running && state.hits.isNotEmpty() }
        act { close() }
        assertTrue(state.hits.isEmpty())
        assertNull(state.asked)
        assertEquals("x", state.query.text)
    }

    private companion object {
        const val TOTAL = 10
    }
}
