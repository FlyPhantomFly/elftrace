package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.CffPatch
import io.elftrace.app.core.models.cffAddress
import java.util.Collections
import java.util.concurrent.Executors
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The flattening state against an engine and a patcher that record what they are asked. */
class FlatteningTest {
    private val asked: MutableList<Pair<String, String>> = Collections.synchronizedList(mutableListOf())
    private val written: MutableList<List<CffPatch>> = Collections.synchronizedList(mutableListOf())
    private val said: MutableList<Pair<String, Boolean>> = Collections.synchronizedList(mutableListOf())

    @Volatile private var failure: String? = null

    @Volatile private var newer = false

    private val engine = object : AnalysisEngine {
        private var tokens = 0L

        override fun analyze(kind: String, args: String, token: Long): String {
            asked += kind to args
            return when (kind) {
                "cff_scan" ->
                    """{"scanned":10,"flattened_count":1,
                        "functions":[{"name":"f","address":"0x1000","cases":5}]}"""
                else ->
                    """{"recovery":{"function":"f","address":"0x1000","entry":
                        {"address":"0x1000","kind":"one","next":["0x1010"]},"cases":[]},
                        "plan":{"patches":[{"address":"0x1008","original":"01000014","patched":"02000014"}],
                        "left":[],"paths_compared":3,"runs_compared":8}}"""
            }
        }

        override suspend fun nop(addresses: List<Long>): List<Long> = emptyList()

        override fun newToken(kind: String) = ++tokens

        override fun cancel(token: Long) = Unit
    }

    private val patcher = object : FlatteningPatcher {
        override suspend fun apply(patches: List<CffPatch>): Int {
            failure?.let { error(it) }
            written += patches
            return patches.size
        }

        override suspend fun takeBack(patches: List<CffPatch>, depth: Int): Boolean = !newer
    }

    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val io = Executors.newCachedThreadPool().asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + main)
    private val flattening = Flattening(scope, engine, patcher, io)

    @After
    fun stop() {
        scope.cancel()
        main.close()
        io.close()
    }

    private fun <T> onMain(block: () -> T): T = runBlocking(main) { block() }

    private fun await(what: String, condition: () -> Boolean) {
        val end = System.currentTimeMillis() + 5_000
        while (!onMain(condition)) {
            check(System.currentTimeMillis() < end) { "timed out waiting for $what" }
            Thread.sleep(2)
        }
    }

    private fun apply() = onMain { flattening.apply { text, failed -> said += text to failed } }

    private fun takeBack() = onMain { flattening.takeBack { text, failed -> said += text to failed } }

    private fun openOne() {
        onMain { flattening.open(0x1000) }
        await("the function") { flattening.function.value != null }
    }

    @Test
    fun `the scan and a function are asked of the engine`() {
        onMain { flattening.find() }
        await("the scan") { flattening.scan.value != null }
        assertEquals(1, flattening.scan.value!!.flattened_count)
        assertEquals(0x1000L, cffAddress(flattening.scan.value!!.functions.single().address))

        openOne()
        assertEquals("cff_function" to """{"address":4096}""", asked.last())
        assertEquals(8, flattening.function.value!!.plan!!.runs_compared)

        onMain { flattening.back() }
        assertEquals(Load.Idle, flattening.function.state.value)
        assertEquals("the list stays", 1, flattening.scan.value!!.functions.size)
    }

    @Test
    fun `a plan is written once and can be taken back`() {
        openOne()
        apply()
        await("the patch") { flattening.applied.value != null }
        apply()
        assertEquals("a second tap writes nothing", 1, written.size)
        assertEquals("Jumps made direct: 1" to false, said.last())

        takeBack()
        await("the undo") { flattening.applied.value == null }
        assertEquals("The function is as it was" to false, said.last())
    }

    @Test
    fun `a refusal is said and nothing counts as applied`() {
        openOne()
        failure = "The code changed since it was checked. Check the function again."
        apply()
        await("the message") { said.isNotEmpty() && !flattening.writing.value }
        assertEquals(failure to true, said.last())
        assertNull(flattening.applied.value)

        failure = null
        apply()
        await("the patch") { flattening.applied.value != null }
        newer = true
        takeBack()
        await("the second message") { said.size == 3 && !flattening.writing.value }
        assertTrue(said.last().first, said.last().second && "Undo" in said.last().first)
        assertTrue("still applied", flattening.applied.value != null)
    }

    @Test
    fun `closing the file forgets everything`() {
        onMain { flattening.find() }
        openOne()
        apply()
        await("the patch") { flattening.applied.value != null }
        onMain { flattening.close() }
        assertEquals(Load.Idle, flattening.scan.state.value)
        assertEquals(Load.Idle, flattening.function.state.value)
        assertNull(flattening.applied.value)
    }
}
