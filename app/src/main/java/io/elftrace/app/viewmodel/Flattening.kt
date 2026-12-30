package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.CffFunction
import io.elftrace.app.core.models.CffScan
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.StateFlow

/**
 * Control flow flattening of the open library: the functions that look
 * flattened, and the one being looked at, with its plan.
 */
class Flattening(
    private val scope: CoroutineScope,
    engine: AnalysisEngine,
    patcher: PlanPatcher,
    io: CoroutineDispatcher
) {
    val scan = Analysis<CffScan>(scope, engine, io, "cff_scan", CffScan::class.java)
    val function = Analysis<CffFunction>(scope, engine, io, "cff_function", CffFunction::class.java)

    private val writer = PlanWriter(scope, patcher)
    val applied: StateFlow<AppliedPlan?> = writer.applied
    val writing: StateFlow<Boolean> = writer.writing

    private var opened = 0L

    fun find() = scan.run()

    fun open(address: Long) {
        opened = address
        writer.forget()
        function.run("""{"address":$address}""")
    }

    /** Asks about the same function again, after a failure. */
    fun retry() = open(opened)

    /** From the function back to the list. */
    fun back() {
        writer.forget()
        function.reset()
    }

    /** Writes the plan on screen; [done] gets the sentence to show and whether it failed. */
    fun apply(done: (String, Boolean) -> Unit) {
        val patches = function.value?.plan?.patches.orEmpty()
        writer.apply(patches, "Jumps made direct: ${patches.size}", done)
    }

    fun takeBack(done: (String, Boolean) -> Unit) = writer.takeBack(done)

    /** The file is closed: nothing of it may reach the next one. */
    fun close() {
        scan.reset()
        back()
    }
}
