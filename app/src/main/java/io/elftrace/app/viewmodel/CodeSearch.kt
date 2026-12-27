package io.elftrace.app.viewmodel

import io.elftrace.app.core.CodeHit
import io.elftrace.app.core.CodeSearchEngine
import io.elftrace.app.core.CodeSearchQuery
import io.elftrace.app.core.SearchKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class CodeSearchState(
    val query: CodeSearchQuery = CodeSearchQuery(),
    /** The question the hits answer; null before the first search. */
    val asked: CodeSearchQuery? = null,
    val hits: List<CodeHit> = emptyList(),
    /** Hits found but not listed. */
    val more: Int = 0,
    /** Functions searched so far, and how many there are (0 until known). */
    val searched: Int = 0,
    val total: Int = 0,
    val running: Boolean = false,
    /** Stopped before the last function, by the user or the hit limit. */
    val stopped: Boolean = false,
    val error: String? = null
)

/**
 * The Analysis screen's code search. It runs on a copy of the open library in
 * small batches of functions, so hits show while it goes on, and Stop or a
 * new question ends it at once.
 */
class CodeSearch(
    private val scope: CoroutineScope,
    private val engine: CodeSearchEngine,
    private val io: CoroutineDispatcher,
    /** Copies the open library and returns the engine's session. */
    private val openSession: suspend () -> Long
) {
    private val _state = MutableStateFlow(CodeSearchState())
    val state: StateFlow<CodeSearchState> = _state.asStateFlow()

    private var job: Job? = null
    private var token: Long? = null

    fun edit(change: (CodeSearchQuery) -> CodeSearchQuery) {
        _state.update { it.copy(query = change(it.query), error = null) }
    }

    fun start() {
        val query = _state.value.query.copy(text = _state.value.query.text.trim())
        if (query.text.isEmpty()) return
        stop()
        val asked = engine.newToken()
        token = asked
        _state.update {
            CodeSearchState(query = it.query, asked = query, running = true)
        }
        job = scope.launch {
            var session: Long? = null
            try {
                session = withContext(NonCancellable) { openSession() }
                var from = 0
                while (true) {
                    val batch = withContext(io) { engine.search(session, query, from, batchSize(query), asked) }
                    if (token != asked) return@launch
                    val stop = batch.done || _state.value.hits.size + batch.hits.size >= MAX_HITS
                    _state.update {
                        val room = (MAX_HITS - it.hits.size).coerceAtLeast(0)
                        it.copy(
                            hits = it.hits + batch.hits.take(room),
                            more = it.more + batch.more + (batch.hits.size - room).coerceAtLeast(0),
                            searched = batch.next,
                            total = batch.total,
                            running = !stop,
                            stopped = stop && !batch.done
                        )
                    }
                    if (stop) break
                    from = batch.next
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (token == asked) {
                    _state.update { it.copy(running = false, error = e.message ?: "The search failed") }
                }
            } finally {
                if (token == asked) token = null
                session?.let { withContext(NonCancellable + io) { engine.close(it) } }
            }
        }
    }

    /** Ends the search; the hits so far stay. */
    fun stop() {
        token?.let(engine::cancel)
        token = null
        job?.cancel()
        job = null
        _state.update { if (it.running) it.copy(running = false, stopped = true) else it }
    }

    /** Another file is open: the hits are about the old one. */
    fun close() {
        stop()
        _state.update { CodeSearchState(query = it.query) }
    }

    private fun batchSize(query: CodeSearchQuery) = when {
        query.kind != SearchKind.Text -> 64
        query.quick -> 8
        else -> 2
    }

    companion object {
        /** Hits kept; a search that finds more stops and says so. */
        const val MAX_HITS = 2000
    }
}
