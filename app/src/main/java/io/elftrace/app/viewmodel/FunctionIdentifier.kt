package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.IdentifyMatch
import io.elftrace.app.core.models.IdentifyReport
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The engine's half of the library function sheet, so its state can be tested on the JVM. */
interface IdentifyEngine {
    /** Matches the shipped and the user's libraries, or only the [picked] file. */
    fun search(token: Long, picked: PickedSignatures?): IdentifyReport

    /** Names the functions and keeps the names for the next time the file is opened. */
    suspend fun name(matches: List<IdentifyMatch>): Boolean
    fun newToken(): Long
    fun cancel(token: Long)
}

/** A signature file the user chose: what to call it, and its text. */
data class PickedSignatures(val name: String, val text: String)

sealed interface IdentifyPhase {
    data object Searching : IdentifyPhase
    data object Ready : IdentifyPhase
    data object Naming : IdentifyPhase
    data class Named(val count: Int) : IdentifyPhase
    data class Failed(val message: String) : IdentifyPhase
}

data class IdentifyState(
    val visible: Boolean = false,
    val phase: IdentifyPhase = IdentifyPhase.Searching,
    val considered: Int = 0,
    val matches: List<IdentifyMatch> = emptyList(),
    /** Libraries with a match and how many, most first. */
    val libraries: List<Pair<String, Int>> = emptyList(),
    /** Libraries the user left out. */
    val without: Set<String> = emptySet(),
    /** The file searched instead of the known libraries. */
    val picked: PickedSignatures? = null
) {
    val chosen: List<IdentifyMatch> = if (without.isEmpty()) matches else matches.filter { it.library !in without }
}

/**
 * State of the library function sheet: it searches when it opens, and names
 * nothing until the user says so.
 */
class FunctionIdentifier(
    private val scope: CoroutineScope,
    private val engine: IdentifyEngine,
    private val io: CoroutineDispatcher
) {
    private val _state = MutableStateFlow(IdentifyState())
    val state: StateFlow<IdentifyState> = _state.asStateFlow()
    private var search: Job? = null
    private var naming: Job? = null
    private var token: Long? = null

    fun show(picked: PickedSignatures? = null) {
        // Names are being written: show that instead of starting over.
        if (_state.value.phase == IdentifyPhase.Naming) {
            _state.update { it.copy(visible = true) }
            return
        }
        stop()
        _state.value = IdentifyState(visible = true, picked = picked)
        val current = engine.newToken()
        token = current
        search = scope.launch {
            val report = try {
                withContext(io) { engine.search(current, picked) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                IdentifyReport(error = e.message ?: "The search failed")
            }
            if (token != current) return@launch
            token = null
            _state.update {
                if (report.error != null) {
                    it.copy(phase = IdentifyPhase.Failed(report.error))
                } else {
                    it.copy(
                        phase = IdentifyPhase.Ready,
                        considered = report.considered,
                        matches = report.matches,
                        libraries = report.matches.groupingBy { match -> match.library }.eachCount()
                            .toList().sortedByDescending { (_, count) -> count }
                    )
                }
            }
        }
    }

    /** Leaves the matches of a library out, or takes them in again. */
    fun toggle(library: String) = _state.update {
        if (it.phase != IdentifyPhase.Ready) return@update it
        it.copy(without = if (library in it.without) it.without - library else it.without + library)
    }

    fun apply() {
        val chosen = _state.value.chosen
        if (_state.value.phase != IdentifyPhase.Ready || chosen.isEmpty()) return
        _state.update { it.copy(phase = IdentifyPhase.Naming) }
        naming = scope.launch {
            val phase = try {
                if (withContext(io) { engine.name(chosen) }) {
                    IdentifyPhase.Named(chosen.size)
                } else {
                    IdentifyPhase.Failed("The names could not be set")
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                IdentifyPhase.Failed(e.message ?: "The names could not be saved")
            }
            _state.update { it.copy(phase = phase) }
        }
    }

    fun hide() {
        stop()
        _state.update { if (it.phase == IdentifyPhase.Naming) it.copy(visible = false) else IdentifyState() }
    }

    /** The file is closed: names for it must not reach the next one. */
    fun close() {
        stop()
        naming?.cancel()
        naming = null
        _state.value = IdentifyState()
    }

    private fun stop() {
        token?.let(engine::cancel)
        token = null
        search?.cancel()
        search = null
    }
}
