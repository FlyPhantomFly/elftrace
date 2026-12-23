package io.elftrace.app.viewmodel

import io.elftrace.app.core.CodeExportEngine
import io.elftrace.app.core.CodeExportException
import io.elftrace.app.core.ExportFormat
import io.elftrace.app.core.ExportOptions
import io.elftrace.app.core.ExportProgress
import io.elftrace.app.core.ExportScope
import io.elftrace.app.core.models.CodeExportSummary
import java.io.File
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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** The export sheet's state against an engine that records what it is asked. */
class CodeExporterTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val opened: MutableSet<Long> = Collections.synchronizedSet(mutableSetOf())
    private val cancelled: MutableSet<Long> = Collections.synchronizedSet(mutableSetOf())
    private val published: MutableList<String> = Collections.synchronizedList(mutableListOf())
    private val counted: MutableList<ExportOptions> = Collections.synchronizedList(mutableListOf())

    @Volatile private var hold: CountDownLatch? = null

    @Volatile private var failure: String? = null
    private var sessions = 0L

    private val engine = object : CodeExportEngine {
        private var tokens = 0L

        override fun count(session: Long, options: ExportOptions, token: Long): Int {
            check(session in opened)
            counted += options
            failure?.let { throw CodeExportException(it) }
            return 40 + options.depth
        }

        override fun run(session: Long, options: ExportOptions, output: String, token: Long): CodeExportSummary {
            check(session in opened)
            File(output).writeText("code")
            if (options.writesMap) File("$output.map").writeText("map")
            hold?.let { latch ->
                while (!latch.await(10, TimeUnit.MILLISECONDS)) {
                    if (token in cancelled) throw CodeExportException("cancelled by the client")
                }
            }
            failure?.let { throw CodeExportException(it) }
            return CodeExportSummary(functions = 3, decompiled = 3, bytes = 4)
        }

        override fun progress(token: Long) = ExportProgress(1, 3, "init")
        override fun close(session: Long) { opened -= session }
        override fun newToken(): Long = ++tokens
        override fun cancel(token: Long) { cancelled += token }
    }

    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + main)
    private lateinit var exporter: CodeExporter
    private val state get() = exporter.state.value

    @Before
    fun create() {
        exporter = CodeExporter(
            scope, engine, Dispatchers.IO,
            openSession = { (++sessions).also { opened += it } },
            cacheDir = File(folder.root, "code-export"),
            publish = { file, name ->
                published += "$name=${file.readText()}"
                "Download/$name"
            }
        )
    }

    @After
    fun stop() {
        scope.cancel()
        main.close()
    }

    private fun act(block: CodeExporter.() -> Unit) = runBlocking { withContext(main) { exporter.block() } }

    private fun await(what: String, condition: () -> Boolean) {
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (!condition()) {
            check(System.nanoTime() < end) { "waiting for $what; state $state" }
            Thread.sleep(5)
        }
    }

    private fun leftovers() = File(folder.root, "code-export").list().orEmpty().toList()

    @Test
    fun `one function needs no counting and is saved under the library's name`() {
        act { show(0x100, "init", "libdemo.so") }
        assertEquals(1, state.count)
        act { start() }
        await("the export") { state.phase is ExportPhase.Done }
        assertEquals("Download/libdemo.so.c", (state.phase as ExportPhase.Done).path)
        assertEquals(listOf("libdemo.so.c=code"), published)
        await("the copy to be freed") { opened.isEmpty() }
        assertTrue(counted.isEmpty())
        assertTrue(leftovers().isEmpty())
    }

    @Test
    fun `a bundle is saved as JavaScript with its map`() {
        act { choose { it.copy(scope = ExportScope.Named) } }
        act { show(12, "render", "index.android.bundle", bundle = true) }
        assertEquals(ExportScope.All, state.options.scope)
        act { choose { it.copy(sourceMap = true) } }
        act { start() }
        await("the export") { state.phase is ExportPhase.Done }
        assertEquals("Download/index.android.bundle.js", (state.phase as ExportPhase.Done).path)
        assertEquals(listOf("index.android.bundle.js=code", "index.android.bundle.js.map=map"), published)
        assertTrue(leftovers().isEmpty())
    }

    @Test
    fun `a new choice is counted and the format alone is not`() {
        act { show(0x100, "init", "libdemo.so") }
        act { choose { it.copy(scope = ExportScope.Callees) } }
        await("the count") { state.count == 41 }
        act { choose { it.copy(depth = 3) } }
        await("the count") { state.count == 43 }
        act { choose { it.copy(format = ExportFormat.Json, quick = true) } }
        assertEquals(43, state.count)
        assertEquals(2, counted.size)
        await("the copies to be freed") { opened.isEmpty() }
    }

    @Test
    fun `hiding keeps the export running and showing finds it`() {
        val latch = CountDownLatch(1).also { hold = it }
        act { show(0x100, "init", "libdemo.so"); start(); hide() }
        assertFalse(state.visible)
        await("progress") { (state.phase as? ExportPhase.Running)?.progress?.done == 1 }
        act { show(0x200, "other", "libother.so") }
        assertTrue(state.visible)
        assertEquals("the export keeps its own library", "libdemo.so", state.options.title)
        latch.countDown()
        await("the export") { state.phase is ExportPhase.Done }
    }

    @Test
    fun `a cancel writes nothing and leaves the choices`() {
        hold = CountDownLatch(1)
        act { show(0x100, "init", "libdemo.so"); start() }
        await("the export to start") { leftovers().isNotEmpty() }
        act { cancel() }
        assertEquals(ExportPhase.Choose, state.phase)
        await("the copy to be freed") { opened.isEmpty() }
        assertTrue(published.isEmpty())
        assertTrue(leftovers().isEmpty())
        assertEquals(ExportPhase.Choose, state.phase)

        // The next one is not disturbed by the last.
        hold = null
        act { start() }
        await("the export") { state.phase is ExportPhase.Done }
    }

    @Test
    fun `failures are shown and can be left`() {
        failure = "no function matches"
        act { show(0x100, "init", "libdemo.so") }
        act { choose { it.copy(scope = ExportScope.Named) } }
        await("the error") { state.countError != null }
        assertEquals("no function matches", state.countError)
        act { start() }
        await("the failure") { state.phase is ExportPhase.Failed }
        failure = null
        act { again() }
        await("the count") { state.count == 41 }
        assertEquals(ExportPhase.Choose, state.phase)
        await("the copies to be freed") { opened.isEmpty() }
    }

    @Test
    fun `closing the screen stops the export`() {
        hold = CountDownLatch(1)
        act { show(0x100, "init", "libdemo.so"); start() }
        await("the export to start") { leftovers().isNotEmpty() }
        act { close() }
        await("the copy to be freed") { opened.isEmpty() }
        assertTrue(published.isEmpty())
    }

    @Test
    fun `file names are safe`() {
        assertEquals("libfoo.so.json", exportFileName("libfoo.so", "json"))
        assertEquals("a_b_.so.c", exportFileName("x/a:b?.so", "c"))
        assertEquals("code.c", exportFileName("", "c"))
    }
}
