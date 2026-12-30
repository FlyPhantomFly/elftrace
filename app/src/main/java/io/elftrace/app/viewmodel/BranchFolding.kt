package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.BcfFunction
import io.elftrace.app.core.models.BcfScan
import io.elftrace.app.core.models.PlanPatch
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.StateFlow

/**
 * Branches of the open library that always go one way: the functions that have
 * them, and the one being looked at.
 */
class BranchFolding(
    scope: CoroutineScope,
    engine: AnalysisEngine,
    patcher: PlanPatcher,
    io: CoroutineDispatcher
) {
    val scan = Analysis<BcfScan>(scope, engine, io, "bcf_scan", BcfScan::class.java)
    val function = Analysis<BcfFunction>(scope, engine, io, "bcf_function", BcfFunction::class.java)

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

    /** Folds the branches on screen; [done] gets the sentence to show and whether it failed. */
    fun apply(done: (String, Boolean) -> Unit) {
        val patches = function.value?.branches.orEmpty().map { PlanPatch(it.address, it.original, it.patched) }
        writer.apply(patches, "Branches folded: ${patches.size}", done)
    }

    fun takeBack(done: (String, Boolean) -> Unit) = writer.takeBack(done)

    /** The file is closed: nothing of it may reach the next one. */
    fun close() {
        scan.reset()
        back()
    }
}
