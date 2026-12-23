package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.HermesString
import io.elftrace.app.core.models.HermesStringPreview
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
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

/** The string editor against an engine that records what it is asked. */
class HermesStringEditorTest {
    private val asked: MutableList<String> = Collections.synchronizedList(mutableListOf())
    private val cancelled: MutableSet<Long> = Collections.synchronizedSet(mutableSetOf())

    @Volatile private var hold: CountDownLatch? = null

    @Volatile private var broken = false

    private val engine = object : StringPreviewEngine {
        private var tokens = 0L

        override fun preview(id: Int, text: String, token: Long): HermesStringPreview {
            asked += "$id=$text"
            hold?.await(5, TimeUnit.SECONDS)
            if (broken) error("the bundle was closed")
            return HermesStringPreview(to = text, uses = text.length)
        }

        override fun newToken() = ++tokens
        override fun cancel(token: Long) { cancelled += token }
    }

    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val native = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + main)
    private val editor = HermesStringEditor(scope, engine, native, pause = 20)
    private val state get() = editor.state.value
    private val title = HermesString(id = 7, value = "Buy now")

    @After
    fun stop() {
        scope.cancel()
        main.close()
        native.close()
    }

    private fun act(block: HermesStringEditor.() -> Unit) = runBlocking { withContext(main) { editor.block() } }

    private fun await(what: String, condition: () -> Boolean) {
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (!condition()) {
            check(System.nanoTime() < end) { "waiting for $what; state $state" }
            Thread.sleep(5)
        }
    }

    @Test
    fun `opening shows the uses and offers no patch`() {
        act { open(title) }
        await("the preview") { state.preview != null }
        assertEquals(listOf("7=Buy now"), asked)
        assertFalse(state.canApply)
        assertFalse(state.checking)
    }

    @Test
    fun `typing asks about the last text only`() {
        act { open(title) }
        await("the preview") { state.preview != null }
        act { edit("G"); edit("Ge"); edit("Get") }
        assertTrue(state.checking)
        await("the preview") { state.preview?.to == "Get" }
        assertEquals(listOf("7=Buy now", "7=Get"), asked)
        assertTrue(state.canApply)
        act { edit("  ") }
        assertFalse(state.canApply)
    }

    @Test
    fun `typing during the first scan keeps the scan and drops its answer`() {
        val latch = CountDownLatch(1).also { hold = it }
        act { open(title) }
        await("the scan") { asked.size == 1 }
        act { edit("Get") }
        assertTrue(cancelled.isEmpty())
        latch.countDown()
        await("the preview") { !state.checking }
        assertEquals("Get", state.preview?.to)
    }

    @Test
    fun `closing stops the engine and forgets the string`() {
        val latch = CountDownLatch(1).also { hold = it }
        act { open(title) }
        await("the scan") { asked.size == 1 }
        act { close() }
        assertEquals(setOf(1L), cancelled)
        latch.countDown()
        Thread.sleep(50)
        assertEquals(HermesStringEditState(), state)
    }

    @Test
    fun `a refusal stays until the text changes`() {
        act { open(title); edit("Get"); applying() }
        assertFalse(state.canApply)
        act { refused("shared storage") }
        assertEquals("shared storage", state.refusal)
        assertTrue(state.canApply)
        act { edit("Got") }
        assertNull(state.refusal)
    }

    @Test
    fun `a failed question is an answer with a reason`() {
        broken = true
        act { open(title) }
        await("the answer") { state.preview != null }
        assertEquals("the bundle was closed", state.preview?.error)
    }
}
