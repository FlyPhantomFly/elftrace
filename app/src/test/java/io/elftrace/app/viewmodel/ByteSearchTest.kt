package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.ByteMatches
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Runnable
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The Hex tab's search against an engine that records what it is asked. */
class ByteSearchTest {
    private var reply = ByteMatches(matches = listOf(0x10, 0x900, 0x5000))
    private val asked = mutableListOf<Pair<String, Boolean>>()
    private val shown = mutableListOf<Long>()
    private val cancelled = mutableListOf<Long>()
    private val engine = object : ByteSearchEngine {
        private var tokens = 0L
        override fun find(query: String, text: Boolean, limit: Int, token: Long): ByteMatches {
            asked += query to text
            return reply
        }

        override fun newToken() = ++tokens
        override fun cancel(token: Long) { cancelled += token }
        override fun show(address: Long) { shown += address }
    }

    /** Holds the engine's work until [release]. */
    private val held = ArrayDeque<Runnable>()
    private val io = object : CoroutineDispatcher() {
        override fun dispatch(context: kotlin.coroutines.CoroutineContext, block: Runnable) { held += block }
    }
    private val search = ByteSearch(CoroutineScope(Dispatchers.Unconfined), engine, io)
    private val state get() = search.state.value

    private fun release() {
        while (held.isNotEmpty()) held.removeFirst().run()
    }

    @Test
    fun `it shows the first match from where the user is, and steps around`() {
        search.start("ff ??", text = false, from = 0x800)
        assertTrue(state.searching)
        release()
        assertFalse(state.searching)
        assertEquals(1, state.index)
        search.step(1)
        search.step(1)
        search.step(-1)
        assertEquals(listOf(0x900L, 0x5000, 0x10, 0x5000), shown)
        assertEquals(listOf("ff ??" to false), asked)
    }

    @Test
    fun `past the last match it starts at the first`() {
        search.start("a", text = true, from = 0x6000)
        release()
        assertEquals(listOf(0x10L), shown)
        assertEquals(listOf("a" to true), asked)
    }

    @Test
    fun `no match and a bad pattern are said, and nothing moves`() {
        reply = ByteMatches()
        search.start("ff", false, 0)
        release()
        assertEquals("Not in this library", state.problem)
        reply = ByteMatches(error = "pattern: 'zz' is not hex")
        search.start("zz", false, 0)
        release()
        assertEquals("pattern: 'zz' is not hex", state.problem)
        search.step(1)
        assertTrue(shown.isEmpty())
        assertNull(state.current)
    }

    @Test
    fun `a replaced search is cancelled and its answer dropped`() {
        search.start("first", true, 0)
        search.start("second", true, 0)
        assertEquals(listOf(1L), cancelled)
        release()
        assertEquals("second", state.query)
        assertEquals(1, shown.size)
        search.start("third", true, 0)
        search.close()
        release()
        assertEquals(ByteSearchState(), state)
        assertEquals(1, shown.size)
    }

    @Test
    fun `after a patch it looks again without moving the view`() {
        search.start("ff", false, 0x900)
        release()
        reply = ByteMatches(matches = listOf(0x10, 0x5000))
        search.again()
        assertEquals("the old matches stay until the answer", 3, state.matches.size)
        release()
        assertEquals(0x5000L, state.current)
        assertEquals(listOf(0x900L), shown)
        search.close()
        search.again()
        release()
        assertEquals("nothing to look for again", 2, asked.size)
    }
}
