package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.CrashFrame
import io.elftrace.app.core.models.CrashReport
import io.elftrace.app.core.models.PathToOffsetReport
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class CrashReaderState(
    val visible: Boolean = false,
    val text: String = "",
    val reading: Boolean = false,
    val report: CrashReport? = null,
    /** The frame whose Path is shown, and the path once it is found. */
    val pathFrame: CrashFrame? = null,
    val path: PathToOffsetReport? = null
)

/** The engine's half, so the state can be tested on the JVM. */
interface CrashEngine {
    fun read(text: String): CrashReport
    fun path(address: Long): PathToOffsetReport
}

/** The Crash report dialog of the Emulate pane: paste or open a report, read it, follow a frame. */
class CrashReader(
    private val scope: CoroutineScope,
    private val engine: CrashEngine,
    private val io: CoroutineDispatcher
) {
    private val _state = MutableStateFlow(CrashReaderState())
    val state: StateFlow<CrashReaderState> = _state.asStateFlow()
    private var job: Job? = null

    fun show() {
        _state.update { it.copy(visible = true) }
    }

    fun hide() {
        _state.update { it.copy(visible = false) }
    }

    fun edit(text: String) {
        _state.update { it.copy(text = text) }
    }

    /** Reads [text], or the text in the field. A file's text replaces what was typed. */
    fun read(text: String = _state.value.text) {
        if (text.isBlank()) return
        job?.cancel()
        _state.update { it.copy(text = text, reading = true, report = null, pathFrame = null, path = null) }
        job = scope.launch {
            val report = withContext(io) { engine.read(text) }
            _state.update { it.copy(reading = false, report = report) }
        }
    }

    /** Back from the frames to the text, to change it. */
    fun again() {
        job?.cancel()
        _state.update { it.copy(reading = false, report = null, pathFrame = null, path = null) }
    }

    fun path(frame: CrashFrame) {
        job?.cancel()
        _state.update { it.copy(pathFrame = frame, path = null) }
        job = scope.launch {
            val found = withContext(io) { engine.path(frame.address) }
            _state.update { if (it.pathFrame == frame) it.copy(path = found) else it }
        }
    }

    fun closePath() {
        _state.update { it.copy(pathFrame = null, path = null) }
    }

    /** Another file is open: the frames are about the old one. The text stays, to read it again. */
    fun reset() {
        job?.cancel()
        _state.update { CrashReaderState(text = it.text) }
    }
}
