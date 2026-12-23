package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.ByteMatches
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

/** Searches the open library; its half of the Hex tab's search, so the state can be tested on the JVM. */
interface ByteSearchEngine {
    fun find(query: String, text: Boolean, limit: Int, token: Long): ByteMatches
    fun newToken(): Long
    fun cancel(token: Long)

    /** Puts [address] on screen. */
    fun show(address: Long)
}

data class ByteSearchState(
    val query: String = "",
    /** [query] is text, not bytes. */
    val text: Boolean = false,
    val searching: Boolean = false,
    val matches: List<Long> = emptyList(),
    /** The library holds more matches than [matches]. */
    val truncated: Boolean = false,
    val index: Int = 0,
    /** Why there is nothing to show: a bad pattern, or no match. */
    val problem: String? = null
) {
    val current: Long? get() = matches.getOrNull(index)
}

/** The search of the Hex tab over everything the open library maps. */
class ByteSearch(
    private val scope: CoroutineScope,
    private val engine: ByteSearchEngine,
    private val io: CoroutineDispatcher
) {
    private val _state = MutableStateFlow(ByteSearchState())
    val state: StateFlow<ByteSearchState> = _state.asStateFlow()
    private var job: Job? = null
    private var token: Long? = null

    /** Shows the first match at or after [from], or the first of all when none follows. */
    fun start(query: String, text: Boolean, from: Long) = run(query, text, from, jump = true)

    /** The bytes changed: looks again and stays where it was. */
    fun again() {
        val was = _state.value
        val at = was.current ?: return
        run(was.query, was.text, at, jump = false)
    }

    private fun run(query: String, text: Boolean, from: Long, jump: Boolean) {
        stop()
        _state.update {
            if (jump) ByteSearchState(query, text, searching = true) else it.copy(searching = true)
        }
        val asked = engine.newToken()
        token = asked
        job = scope.launch {
            val found = try {
                withContext(io) { engine.find(query, text, LIMIT, asked) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                ByteMatches(error = e.message ?: "The search failed")
            }
            if (token != asked) return@launch
            token = null
            val problem = found.error ?: "Not in this library".takeIf { found.matches.isEmpty() }
            _state.value = ByteSearchState(
                query, text,
                matches = found.matches,
                truncated = found.truncated,
                index = found.matches.indexOfFirst { it >= from }.coerceAtLeast(0),
                problem = problem
            )
            if (jump) _state.value.current?.let(engine::show)
        }
    }

    /** The next match, or the previous one with -1; past the end it starts over. */
    fun step(by: Int) {
        _state.update {
            if (it.matches.isEmpty()) it else it.copy(index = Math.floorMod(it.index + by, it.matches.size))
        }
        _state.value.current?.let(engine::show)
    }

    fun close() {
        stop()
        _state.value = ByteSearchState()
    }

    private fun stop() {
        token?.let(engine::cancel)
        token = null
        job?.cancel()
        job = null
    }

    companion object {
        const val LIMIT = 1000
    }
}
