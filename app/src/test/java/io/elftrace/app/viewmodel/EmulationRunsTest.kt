package io.elftrace.app.viewmodel

import io.elftrace.app.core.db.RunRecord
import io.elftrace.app.core.models.EmuFault
import io.elftrace.app.core.models.EmuImportCall
import io.elftrace.app.core.models.EmuTraceStep
import io.elftrace.app.core.models.EmulationReport
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Kept runs against a store held in a list. */
class EmulationRunsTest {
    private val rows = mutableListOf<RunRecord>()
    private var next = 0L
    private var open = true
    private val runs = EmulationRuns(
        object : EmulationRuns.RunStore {
            override suspend fun save(function: Long, form: String, report: String): Long? {
                if (!open) return null
                rows += RunRecord(++next, "k", function, form, report, 1000L * next)
                rows.filter { it.function == function }.sortedByDescending { it.id }.drop(10).forEach { rows.remove(it) }
                return next
            }

            override suspend fun load() = if (open) rows.sortedByDescending { it.id } else emptyList()
            override suspend fun remove(id: Long) {
                rows.removeAll { it.id == id }
            }
        }
    )

    private val returned = EmulationReport(function = 0x10, returned = true, return_value = 1, imports_called = listOf(EmuImportCall("strcmp", 1)))

    @Test
    fun `a run is kept with its inputs and read back after a restart`() = runBlocking {
        val form = EmulationForm(args = "1, 2", stackString = "key", java = listOf(JavaArgument("0", "hello")))
        runs.keep(0x10, form, withObject = true, report = returned)
        assertEquals(1, runs.runs.value.size)
        runs.clear()
        runs.reload()
        val back = runs.runs.value.single()
        assertEquals(form, back.form)
        assertTrue(back.withObject)
        assertEquals(returned, back.report)
        assertEquals("(1, 2) \"key\" with object +1 more", back.inputs)
        assertEquals("returned 0x1", back.outcome)
    }

    @Test
    fun `ten runs are kept for a function, a cancelled one is not, and one can be forgotten`() = runBlocking {
        repeat(12) { runs.keep(0x10, EmulationForm(args = "$it"), false, returned) }
        runs.keep(0x20, EmulationForm(), false, returned)
        runs.keep(0x10, EmulationForm(), false, EmulationReport(error = "cancelled by the client"))
        val kept = runs.runs.value
        assertEquals(10, kept.count { it.function == 0x10L })
        assertEquals("11", kept.first { it.function == 0x10L }.form.args)
        runs.reload()
        assertEquals(kept.map { it.id }, runs.runs.value.map { it.id })
        runs.remove(kept.first())
        assertEquals(10, runs.runs.value.size)
        // No file open: nothing is kept.
        open = false
        runs.keep(0x10, EmulationForm(), false, returned)
        assertEquals(10, runs.runs.value.size)
    }

    @Test
    fun `a long report is cut to what a comparison shows`() = runBlocking {
        val long = returned.copy(trace = List(5000) { EmuTraceStep(address = it.toLong(), symbol = "f$it") })
        runs.keep(0x10, EmulationForm(), false, long)
        runs.reload()
        assertEquals(20, runs.runs.value.single().report.trace.size)
    }

    @Test
    fun `a comparison lists what was set and marks what changed`() {
        val older = SavedRun(1, 0x10, EmulationForm(args = "1"), false, returned, 0)
        val newer = SavedRun(
            2, 0x10, EmulationForm(args = "2"), false,
            EmulationReport(function = 0x10, stop_reason = "fault", fault = EmuFault("read", 0x40)), 0
        )
        val lines = compareRuns(older, newer).associateBy { it.label }
        assertEquals("1", lines.getValue("Arguments").left)
        assertEquals("2", lines.getValue("Arguments").right)
        assertEquals("read 0x40", lines.getValue("Fault").right)
        assertEquals("0x1 (1)", lines.getValue("Return").left)
        assertEquals("strcmp×1", lines.getValue("Imports").left)
        assertTrue("nothing set in either is left out", "Stack string" !in lines)
        assertEquals(listOf("Inputs", "Result"), compareRuns(older, newer).map { it.section }.distinct())
        assertTrue(compareRuns(older, older).all { it.same })
    }
}
