package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.SecurityReport
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The engine's half of the Security tab, so its state can be tested on the JVM. */
interface SecurityEngine {
    fun check(token: Long): SecurityReport
    fun newToken(): Long
    fun cancel(token: Long)
}

/** State of the Security tab. The library is read once, when the tab is first shown. */
class SecurityCheck(
    private val scope: CoroutineScope,
    private val engine: SecurityEngine,
    private val io: CoroutineDispatcher
) {
    private val _state = MutableStateFlow(Loadable<SecurityReport>())
    val state: StateFlow<Loadable<SecurityReport>> = _state.asStateFlow()
    private var running: Pair<Job, Long>? = null

    /** The tab is on screen. */
    fun show() {
        if (_state.value.value == null && !_state.value.loading && _state.value.error == null) start()
    }

    fun start() {
        stop()
        val token = engine.newToken()
        _state.value = Loadable(loading = true)
        val job = scope.launch {
            _state.value = try {
                val report = withContext(io) { engine.check(token) }
                if (report.error == null) Loadable(report) else Loadable(error = report.error)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Loadable(error = e.message ?: "The library could not be checked")
            }
        }
        running = job to token
    }

    /** Another file is open, or its bytes changed: what was found no longer holds. */
    fun clear() {
        stop()
        _state.value = Loadable()
    }

    private fun stop() {
        running?.let { (job, token) ->
            engine.cancel(token)
            job.cancel()
        }
        running = null
    }
}
