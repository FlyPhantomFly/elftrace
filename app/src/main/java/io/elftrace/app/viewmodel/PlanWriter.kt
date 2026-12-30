package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.PlanPatch
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** The writing half of a patch plan, so its state can be tested on the JVM. */
interface PlanPatcher {
    /**
     * Writes every patch, or none, each an entry of its own in the undo list.
     * Returns how long that list then is; throws with the reason otherwise.
     */
    suspend fun apply(patches: List<PlanPatch>): Int

    /**
     * Takes [patches] back if they are still the newest changes, the undo list
     * being [depth] long. False, and nothing undone, when something else
     * changed since.
     */
    suspend fun takeBack(patches: List<PlanPatch>, depth: Int): Boolean
}

/** What was written for the function on screen. */
data class AppliedPlan(val patches: List<PlanPatch>, val depth: Int)

/** Writes one function's plan and takes it back. Use it from the main thread. */
class PlanWriter(private val scope: CoroutineScope, private val patcher: PlanPatcher) {
    private val _applied = MutableStateFlow<AppliedPlan?>(null)
    val applied: StateFlow<AppliedPlan?> = _applied.asStateFlow()

    private val _writing = MutableStateFlow(false)

    /** A patch or an undo is on its way: a second tap must wait. */
    val writing: StateFlow<Boolean> = _writing.asStateFlow()

    /** Writes [patches]; [done] gets the sentence to show and whether it failed. */
    fun apply(patches: List<PlanPatch>, said: String, done: (String, Boolean) -> Unit) {
        if (patches.isEmpty() || _applied.value != null) return
        write(done) {
            val depth = patcher.apply(patches)
            _applied.value = AppliedPlan(patches, depth)
            said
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

    /** Another function, or none, is on screen. */
    fun forget() {
        _applied.value = null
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
}
