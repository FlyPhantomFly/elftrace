package io.elftrace.app.viewmodel

import io.elftrace.app.core.CodeExportEngine
import io.elftrace.app.core.ExportOptions
import io.elftrace.app.core.ExportProgress
import io.elftrace.app.core.ExportScope
import io.elftrace.app.core.models.CodeExportSummary
import java.io.File
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.coroutines.coroutineContext

sealed interface ExportPhase {
    data object Choose : ExportPhase
    data class Running(val progress: ExportProgress = ExportProgress(), val seconds: Int = 0) : ExportPhase
    data class Done(val path: String, val summary: CodeExportSummary) : ExportPhase
    data class Failed(val message: String) : ExportPhase
}

data class CodeExportState(
    /** The sheet is on screen. An export goes on while it is hidden. */
    val visible: Boolean = false,
    val functionName: String = "",
    val options: ExportOptions = ExportOptions(),
    /** Functions the choice covers; null while they are being counted. */
    val count: Int? = null,
    val countError: String? = null,
    val phase: ExportPhase = ExportPhase.Choose
)

/**
 * State of the code export sheet.
 *
 * The engine works on a copy of the open library, so navigating, patching and
 * even opening another file go on during an export. A copy is made when the
 * sheet opens, to count functions, and a fresh one when the export starts, so
 * the file has the edits made up to then.
 */
class CodeExporter(
    private val scope: CoroutineScope,
    private val engine: CodeExportEngine,
    private val io: CoroutineDispatcher,
    /** Copies the open library and returns the engine's session. */
    private val openSession: suspend () -> Long,
    private val cacheDir: File,
    /** Puts a finished file where the user finds it and returns that place. */
    private val publish: (File, String) -> String
) {
    private val _state = MutableStateFlow(CodeExportState())
    val state: StateFlow<CodeExportState> = _state.asStateFlow()

    private class Running(val job: Job, val token: Long)

    private var pruned = false
    private var counting: Running? = null
    private var export: Running? = null

    /** Opens the sheet for a function, or shows the export that is running. */
    fun show(address: Long, functionName: String, libraryName: String, bundle: Boolean = false) {
        if (export != null) {
            _state.update { it.copy(visible = true) }
            return
        }
        val before = _state.value.options
        _state.value = CodeExportState(
            visible = true,
            functionName = functionName,
            options = before.copy(
                address = address,
                title = libraryName,
                bundle = bundle,
                // A bundle names every function, so the two are the same there.
                scope = if (bundle && before.scope == ExportScope.Named) ExportScope.All else before.scope
            )
        )
        count()
    }

    /** Closes the sheet; a running export continues. */
    fun hide() {
        stop(counting)
        counting = null
        _state.update { it.copy(visible = false) }
    }

    fun choose(change: (ExportOptions) -> ExportOptions) {
        if (_state.value.phase != ExportPhase.Choose) return
        val before = _state.value.options
        val after = change(before)
        _state.update { it.copy(options = after) }
        if (after.scope != before.scope || after.depth != before.depth) count()
    }

    fun start() {
        if (export != null || _state.value.phase != ExportPhase.Choose) return
        stop(counting)
        counting = null
        val options = _state.value.options
        val token = engine.newToken()
        _state.update { it.copy(phase = ExportPhase.Running()) }
        val job = scope.launch(start = CoroutineStart.LAZY) {
            val phase = try {
                export(options, token)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                ExportPhase.Failed(e.message ?: "The export failed")
            }
            // A cancel has already put the sheet back to the choices.
            if (export?.token == token) {
                export = null
                _state.update { it.copy(phase = phase) }
            }
        }
        export = Running(job, token)
        job.start()
    }

    /** Stops the export; nothing is written. */
    fun cancel() {
        stop(export ?: return)
        export = null
        _state.update { it.copy(phase = ExportPhase.Choose) }
        if (_state.value.visible && _state.value.count == null) count()
    }

    /** From a finished or failed export back to the choices. */
    fun again() {
        if (export != null) return
        _state.update { it.copy(phase = ExportPhase.Choose) }
        count()
    }

    /** The screen is gone: stop everything. */
    fun close() {
        stop(counting)
        stop(export)
        counting = null
        export = null
        _state.value = CodeExportState()
    }

    private fun stop(running: Running?) {
        running ?: return
        engine.cancel(running.token)
        running.job.cancel()
    }

    private fun count() {
        stop(counting)
        val options = _state.value.options
        if (options.scope == ExportScope.Function) {
            counting = null
            _state.update { it.copy(count = 1, countError = null) }
            return
        }
        _state.update { it.copy(count = null, countError = null) }
        val token = engine.newToken()
        val job = scope.launch(start = CoroutineStart.LAZY) {
            val result = runCatching {
                withSession { session -> withContext(io) { engine.count(session, options, token) } }
            }
            result.exceptionOrNull()?.let { if (it is CancellationException) throw it }
            if (counting?.token == token) {
                counting = null
                _state.update {
                    it.copy(count = result.getOrNull(), countError = result.exceptionOrNull()?.message)
                }
            }
        }
        counting = Running(job, token)
        job.start()
    }

    private suspend fun export(options: ExportOptions, token: Long): ExportPhase {
        val ticker = scope.launch {
            var seconds = 0
            while (true) {
                delay(1000)
                seconds++
                val progress = withContext(io) { engine.progress(token) }
                _state.update {
                    val running = it.phase as? ExportPhase.Running ?: return@update it
                    if (export?.token != token) return@update it
                    it.copy(phase = running.copy(progress = progress ?: running.progress, seconds = seconds))
                }
            }
        }
        try {
            return withSession { session ->
                withContext(io) {
                    // What a killed app left. Only once: a cancelled export may
                    // still be writing its own file.
                    if (!pruned) cacheDir.deleteRecursively()
                    pruned = true
                    cacheDir.mkdirs()
                    val file = File(cacheDir, "export-$token.${options.extension}")
                    val map = File("${file.path}.map")
                    try {
                        val summary = engine.run(session, options, file.path, token)
                        ensureActive()
                        val name = exportFileName(options.title, options.extension)
                        val path = publish(file, name)
                        if (options.writesMap) publish(map, "$name.map")
                        ExportPhase.Done(path, summary)
                    } finally {
                        file.delete()
                        map.delete()
                    }
                }
            }
        } finally {
            ticker.cancel()
        }
    }

    /** A cancelled caller still gives the copy back: it can be a large file. */
    private suspend fun <T> withSession(use: suspend (Long) -> T): T {
        var session: Long? = null
        try {
            withContext(NonCancellable) { session = openSession() }
            coroutineContext.ensureActive()
            return use(session!!)
        } finally {
            session?.let { withContext(NonCancellable + io) { engine.close(it) } }
        }
    }
}

/** `libfoo.so` becomes `libfoo.so.c`; characters Downloads refuses become `_`. */
internal fun exportFileName(library: String, extension: String): String {
    val base = library.substringAfterLast('/').replace(Regex("[\\\\:*?\"<>|\\p{Cntrl}]"), "_").trim()
    return "${base.ifEmpty { "code" }}.$extension"
}
