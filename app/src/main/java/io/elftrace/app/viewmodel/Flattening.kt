package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.CffFunction
import io.elftrace.app.core.models.CffPatch
import io.elftrace.app.core.models.CffScan
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** The writing half of flattening, so its state can be tested on the JVM. */
interface FlatteningPatcher {
    /**
     * Writes every patch, or none, each an entry of its own in the undo list.
     * Returns how long that list then is; throws with the reason otherwise.
     */
    suspend fun apply(patches: List<CffPatch>): Int

    /**
     * Takes [patches] back if they are still the newest changes, the undo list
     * being [depth] long. False, and nothing undone, when something else
     * changed since.
     */
    suspend fun takeBack(patches: List<CffPatch>, depth: Int): Boolean
}

/** What was written for the function on screen. */
data class FlatteningApplied(val patches: List<CffPatch>, val depth: Int)

/**
 * Control flow flattening of the open library: the functions that look
 * flattened, and the one being looked at, with its plan.
 */
class Flattening(
    private val scope: CoroutineScope,
    engine: AnalysisEngine,
    private val patcher: FlatteningPatcher,
    io: CoroutineDispatcher
) {
    val scan = Analysis<CffScan>(scope, engine, io, "cff_scan", CffScan::class.java)
    val function = Analysis<CffFunction>(scope, engine, io, "cff_function", CffFunction::class.java)

    private val _applied = MutableStateFlow<FlatteningApplied?>(null)
    val applied: StateFlow<FlatteningApplied?> = _applied.asStateFlow()

    private val _writing = MutableStateFlow(false)

    /** A patch or an undo is on its way: a second tap must wait. */
    val writing: StateFlow<Boolean> = _writing.asStateFlow()

    private var opened = 0L

    fun find() = scan.run()

    fun open(address: Long) {
        opened = address
        _applied.value = null
        function.run("""{"address":$address}""")
    }

    /** Asks about the same function again, after a failure. */
    fun retry() = open(opened)

    /** From the function back to the list. */
    fun back() {
        _applied.value = null
        function.reset()
    }

    /** Writes the plan on screen; [done] gets the sentence to show and whether it failed. */
    fun apply(done: (String, Boolean) -> Unit) {
        val patches = function.value?.plan?.patches.orEmpty()
        if (patches.isEmpty() || _applied.value != null) return
        write(done) {
            val depth = patcher.apply(patches)
            _applied.value = FlatteningApplied(patches, depth)
            "Jumps made direct: ${patches.size}"
        }
    }

    fun takeBack(done: (String, Boolean) -> Unit) {
        val made = _applied.value ?: return
        write(done) {
            check(patcher.takeBack(made.patches, made.depth)) {
                "Something else changed since. Use Undo to take changes back one at a time."
            }
            _applied.value = null
            "The function is as it was"
        }
    }

    private fun write(done: (String, Boolean) -> Unit, change: suspend () -> String) {
        if (_writing.value) return
        _writing.value = true
        scope.launch {
            try {
                done(change(), false)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                done(e.message ?: "The change could not be written", true)
            } finally {
                _writing.value = false
            }
        }
    }

    /** The file is closed: nothing of it may reach the next one. */
    fun close() {
        scan.reset()
        back()
    }
}
