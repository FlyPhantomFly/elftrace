package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.CrashFrame
import io.elftrace.app.core.models.CrashReport
import io.elftrace.app.core.models.CrashStack
import io.elftrace.app.core.models.PathToOffsetReport
import java.util.Collections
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

class CrashReaderTest {
    private val read: MutableList<String> = Collections.synchronizedList(mutableListOf())
    private val frame = CrashFrame(
        0, "0x6f0", "/data/app/x/base.apk!libfoo.so",
        match = "build_id", function = "check", function_address = "0x6d4", offset = 0x1c
    )
    private val engine = object : CrashEngine {
        override fun read(text: String): CrashReport {
            read += text
            return CrashReport(frames = 1, matched = 1, stacks = listOf(CrashStack(listOf(frame))))
        }

        override fun path(address: Long) = PathToOffsetReport(target_address = address, function_name = "check")
    }
    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + main)
    private val reader = CrashReader(scope, engine, Dispatchers.IO)
    private val state get() = reader.state.value

    @After
    fun stop() {
        scope.cancel()
        main.close()
    }

    private fun act(block: CrashReader.() -> Unit) = runBlocking { withContext(main) { reader.block() } }

    private fun await(what: String, condition: () -> Boolean) {
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (!condition()) {
            check(System.nanoTime() < end) { "waiting for $what; state $state" }
            Thread.sleep(5)
        }
    }

    @Test
    fun `a pasted report is read and a frame's path found`() {
        act { show() }
        act { read() }
        assertTrue("nothing to read", read.isEmpty())
        act { edit("#00 pc 6f0 libfoo.so") }
        act { read() }
        await("the report") { state.report != null }
        assertFalse(state.reading)
        assertEquals(listOf("#00 pc 6f0 libfoo.so"), read.toList())
        assertEquals(0x6f0L, state.report!!.stacks[0].frames[0].address)
        assertEquals(0x6d4L, frame.functionStart)
        assertEquals("libfoo.so", frame.libraryName)
        act { path(frame) }
        await("the path") { state.path != null }
        assertEquals(0x6f0L, state.path!!.target_address)
        act { closePath() }
        assertNull(state.pathFrame)
    }

    @Test
    fun `a file's text replaces what was typed and another library clears the frames`() {
        act { edit("typed") }
        act { read("from a file") }
        await("the report") { state.report != null }
        assertEquals("from a file", state.text)
        act { again() }
        assertNull(state.report)
        act { read() }
        await("the report") { state.report != null }
        act { reset() }
        assertNull(state.report)
        assertFalse(state.visible)
        assertEquals("from a file", state.text)
        assertEquals(listOf("from a file", "from a file"), read.toList())
    }
}
