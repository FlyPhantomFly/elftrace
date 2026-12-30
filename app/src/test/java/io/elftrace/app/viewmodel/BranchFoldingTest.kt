package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.PlanPatch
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
import org.junit.Test

/** The fake-branch state against an engine and a patcher that record what they are asked. */
class BranchFoldingTest {
    private val asked: MutableList<Pair<String, String>> = Collections.synchronizedList(mutableListOf())
    private val written: MutableList<List<PlanPatch>> = Collections.synchronizedList(mutableListOf())
    private val said: MutableList<Pair<String, Boolean>> = Collections.synchronizedList(mutableListOf())

    private val engine = object : AnalysisEngine {
        private var tokens = 0L

        override fun analyze(kind: String, args: String, token: Long): String {
            asked += kind to args
            return when (kind) {
                "bcf_scan" ->
                    """{"scanned":10,"foldable_count":1,
                        "functions":[{"name":"f","address":"0x1000","branches":2}]}"""
                else ->
                    """{"function":"f","address":"0x1000","runs_compared":10,"left":[],"branches":[
                        {"address":"0x1008","taken":true,"target":"0x1020","original":"4b000054","patched":"06000014"},
                        {"address":"0x1030","taken":false,"target":"0x1040","original":"4a000054","patched":"1f2003d5"}]}"""
            }
        }

        override suspend fun nop(addresses: List<Long>): List<Long> = emptyList()

        override fun newToken(kind: String) = ++tokens

        override fun cancel(token: Long) = Unit
    }

    private val patcher = object : PlanPatcher {
        override suspend fun apply(patches: List<PlanPatch>): Int {
            written += patches
            return patches.size
        }

        override suspend fun takeBack(patches: List<PlanPatch>, depth: Int): Boolean = true
    }

    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val io = Executors.newCachedThreadPool().asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + main)
    private val folding = BranchFolding(scope, engine, patcher, io)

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

    @Test
    fun `the branches on screen are the ones written, once, and can be taken back`() {
        onMain { folding.find() }
        await("the scan") { folding.scan.value != null }
        assertEquals(0x1000L, cffAddress(folding.scan.value!!.functions.single().address))
        onMain { folding.open(0x1000) }
        await("the function") { folding.function.value != null }
        assertEquals("bcf_function" to """{"address":4096}""", asked.last())

        onMain { folding.apply { text, failed -> said += text to failed } }
        await("the patch") { folding.applied.value != null }
        onMain { folding.apply { text, failed -> said += text to failed } }
        assertEquals("a second tap writes nothing", 1, written.size)
        assertEquals(
            listOf(PlanPatch("0x1008", "4b000054", "06000014"), PlanPatch("0x1030", "4a000054", "1f2003d5")),
            written.single()
        )
        assertEquals("Branches folded: 2" to false, said.last())

        onMain { folding.takeBack { text, failed -> said += text to failed } }
        await("the undo") { folding.applied.value == null }

        onMain { folding.close() }
        assertEquals(Load.Idle, folding.scan.state.value)
        assertEquals(Load.Idle, folding.function.state.value)
        assertNull(folding.applied.value)
    }
}
