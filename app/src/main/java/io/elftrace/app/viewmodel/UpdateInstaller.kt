package io.elftrace.app.viewmodel

import io.elftrace.app.core.ReleaseInfo
import io.elftrace.app.core.UpdateDownload
import io.elftrace.app.core.UpdateDownloadException
import java.io.File
import java.net.HttpURLConnection
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Where downloading and installing a new version stands, for the Updates tab. */
sealed interface UpdateInstallState {
    data object Idle : UpdateInstallState
    data class Downloading(val version: String, val received: Long, val total: Long) : UpdateInstallState
    data class Verifying(val version: String) : UpdateInstallState

    /** Android needs the user to allow this app to install apps first. */
    data class NeedsPermission(val version: String) : UpdateInstallState

    /** The APK is proven and Android's installer is asking the user. */
    data class Installing(val version: String) : UpdateInstallState

    /** Android installed it; an update of this app usually closes it first. */
    data class Installed(val version: String) : UpdateInstallState
    data class Failed(val version: String, val message: String) : UpdateInstallState
}

/** What the installer needs from the device; tests replace it. */
interface UpdateSteps {
    /** Where the APK is downloaded. */
    val directory: File

    fun checksums(release: ReleaseInfo, onConnection: (HttpURLConnection) -> Unit): String

    /** Downloads the APK to [target] and returns the SHA-256 of what arrived. */
    fun download(
        release: ReleaseInfo,
        target: File,
        onProgress: (Long, Long) -> Unit,
        onConnection: (HttpURLConnection) -> Unit
    ): String

    /** Null when [apk] is this app, newer, and signed by the same key; else why not. */
    fun verify(apk: File, release: ReleaseInfo): String?

    fun mayInstall(): Boolean

    fun askToAllowInstalls()

    /** Hands [apk] to Android. Null when installed, else Android's reason. */
    suspend fun install(apk: File): String?
}

/**
 * Downloads the newer release, proves it (hash against `SHA256SUMS` and
 * GitHub, then the signer against the installed app) and hands it to
 * Android, which asks the user before it replaces anything. One run at a
 * time; [cancel] stops a download and deletes the partial file. A proven
 * APK is kept so that a declined install can be tried again without
 * downloading it twice.
 */
class UpdateInstaller(
    private val scope: CoroutineScope,
    private val steps: UpdateSteps
) {
    private val _state = MutableStateFlow<UpdateInstallState>(UpdateInstallState.Idle)
    val state: StateFlow<UpdateInstallState> = _state.asStateFlow()
    private var job: Job? = null
    private var proven: Pair<String, File>? = null

    val busy: Boolean
        get() = job?.isActive == true

    /** Starts (or retries) the update to [release]; ignored while one runs. */
    fun start(release: ReleaseInfo) {
        if (busy) return
        job = scope.launch { run(release) }
    }

    /** Stops a download or check; Android's own question cannot be withdrawn. */
    fun cancel() {
        val running = job ?: return
        if (_state.value is UpdateInstallState.Installing) return
        running.cancel()
    }

    /** Opens the Install unknown apps switch; the user then taps Install again. */
    fun allowInstalls() = steps.askToAllowInstalls()

    private suspend fun run(release: ReleaseInfo) {
        val version = release.version
        val target = File(steps.directory, UpdateDownloadName.of(release))
        try {
            val ready = proven?.takeIf { (v, file) -> v == version && file.isFile }?.second
                ?: download(release, target)
            if (!steps.mayInstall()) {
                _state.value = UpdateInstallState.NeedsPermission(version)
                return
            }
            _state.value = UpdateInstallState.Installing(version)
            val failure = steps.install(ready)
            _state.value = if (failure == null) {
                UpdateInstallState.Installed(version)
            } else {
                UpdateInstallState.Failed(version, failure)
            }
        } catch (e: CancellationException) {
            if (proven?.second != target) target.delete()
            _state.value = UpdateInstallState.Idle
            throw e
        } catch (e: UpdateDownloadException) {
            _state.value = UpdateInstallState.Failed(version, e.message ?: "The update failed")
        } catch (e: Exception) {
            _state.value = UpdateInstallState.Failed(version, "The update failed")
        }
    }

    private suspend fun download(release: ReleaseInfo, target: File): File {
        val version = release.version
        proven = null
        _state.value = UpdateInstallState.Downloading(version, 0, release.apk?.size ?: 0)
        val expected = interruptible { onConnection ->
            UpdateDownload.expectedHash(release, steps.checksums(release, onConnection))
        }
        withContext(Dispatchers.IO) {
            steps.directory.deleteRecursively()
            steps.directory.mkdirs()
        }
        var shown = -1L
        val actual = interruptible { onConnection ->
            steps.download(release, target, { received, total ->
                // A state per percent is enough for the bar and spares recompositions.
                val step = if (total > 0) received * 100 / total else received
                if (step != shown) {
                    shown = step
                    _state.value = UpdateInstallState.Downloading(version, received, total)
                }
            }, onConnection)
        }
        _state.value = UpdateInstallState.Verifying(version)
        val problem = withContext(Dispatchers.IO) {
            if (actual != expected) {
                "The download does not match SHA256SUMS"
            } else {
                steps.verify(target, release)
            }
        }
        if (problem != null) {
            target.delete()
            throw UpdateDownloadException(problem)
        }
        proven = version to target
        return target
    }

    /**
     * Runs blocking network work on the IO dispatcher. A cancel closes the
     * open connection, so the read fails at once instead of after its
     * timeout, and the cancellation is what the caller sees.
     */
    private suspend fun <T> interruptible(work: ((HttpURLConnection) -> Unit) -> T): T {
        val open = AtomicReference<HttpURLConnection?>(null)
        fun disconnect() {
            val connection = open.getAndSet(null) ?: return
            try {
                connection.disconnect()
            } catch (_: Exception) {
                // The cancellation is the useful result.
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
                    val io: CoroutineScope = this
                    work { connection ->
                        open.set(connection)
                        io.ensureActive()
                    }
                }
            } catch (e: Throwable) {
                currentCoroutineContext().ensureActive()
                throw e
            } finally {
                watcher.cancel()
                open.set(null)
            }
        }
    }
}

/** The local file name of a downloaded release. */
internal object UpdateDownloadName {
    fun of(release: ReleaseInfo): String = release.apk?.name ?: "ELFTrace_${release.version}.apk"
}
