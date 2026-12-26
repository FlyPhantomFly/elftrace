package io.elftrace.app.viewmodel

import io.elftrace.app.core.AppUpdateChecker
import io.elftrace.app.core.ReleaseInfo
import io.elftrace.app.core.UpdateCheckException
import java.net.HttpURLConnection
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** What the Updates tab shows about the last GitHub release check. */
sealed interface UpdateCheckState {
    data object Idle : UpdateCheckState
    data object Checking : UpdateCheckState
    data class UpToDate(val current: String, val latest: String) : UpdateCheckState
    data class Available(val current: String, val release: ReleaseInfo) : UpdateCheckState
    data class Failed(val message: String) : UpdateCheckState
}

/**
 * State holder for the manual update check. It runs only when asked, keeps
 * the result for the lifetime of the screen, and turns failures into a short
 * message instead of an exception on the UI thread.
 */
class UpdateChecker(
    private val currentVersion: String,
    private val fetch: (String, (HttpURLConnection) -> Unit) -> ReleaseInfo = { version, onConnection ->
        AppUpdateChecker.fetchLatestRelease(version, onConnection = onConnection)
    }
) {
    private val _state = MutableStateFlow<UpdateCheckState>(UpdateCheckState.Idle)
    val state: StateFlow<UpdateCheckState> = _state.asStateFlow()
    private val checking = AtomicBoolean(false)

    suspend fun checkForUpdate() {
        if (!checking.compareAndSet(false, true)) return
        _state.value = UpdateCheckState.Checking
        var cancelled = false
        try {
            val release = fetchRelease()
            currentCoroutineContext().ensureActive()
            _state.value = if (AppUpdateChecker.isNewerVersion(release.version, currentVersion)) {
                UpdateCheckState.Available(currentVersion, release)
            } else {
                UpdateCheckState.UpToDate(currentVersion, release.version)
            }
        } catch (e: CancellationException) {
            cancelled = true
            throw e
        } catch (e: UpdateCheckException) {
            _state.value = UpdateCheckState.Failed(e.message ?: "Could not check for updates")
        } catch (e: Exception) {
            _state.value = UpdateCheckState.Failed("Could not check for updates")
        } finally {
            checking.set(false)
            if (cancelled) _state.value = UpdateCheckState.Idle
        }
    }

    /**
     * Runs the blocking HTTP request on the IO dispatcher while a watcher
     * closes the socket if the caller goes away, so cancelling a check does
     * not leave the connection waiting out its 10 second read timeout.
     */
    private suspend fun fetchRelease(): ReleaseInfo {
        val open = AtomicReference<HttpURLConnection?>(null)
        fun disconnect() {
            val connection = open.getAndSet(null) ?: return
            try {
                connection.disconnect()
            } catch (_: Exception) {
                // The check's own cancellation or error is the useful result.
            }
        }
        return coroutineScope {
            val watcher = launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    awaitCancellation()
                } finally {
                    disconnect()
                }
            }
            try {
                withContext(Dispatchers.IO) {
                    val ioScope: CoroutineScope = this
                    fetch(currentVersion) { connection ->
                        open.set(connection)
                        ioScope.ensureActive()
                    }
                }
            } catch (e: Throwable) {
                currentCoroutineContext().ensureActive()
                throw e
            } finally {
                watcher.cancel()
                disconnect()
            }
        }
    }
}
