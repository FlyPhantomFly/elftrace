package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.HermesString
import io.elftrace.app.core.models.HermesStringPreview
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Asks the open bundle what a new text would change. */
interface StringPreviewEngine {
    fun preview(id: Int, text: String, token: Long): HermesStringPreview
    fun newToken(): Long
    fun cancel(token: Long)
}

data class HermesStringEditState(
    /** The string being edited; null while one is being chosen. */
    val string: HermesString? = null,
    val text: String = "",
    /** The answer for [text]; the one before it stays while the next is awaited. */
    val preview: HermesStringPreview? = null,
    val checking: Boolean = false,
    val applying: Boolean = false,
    /** Why the patch was refused. */
    val refusal: String? = null
) {
    val changed: Boolean get() = string != null && text != string.value
    val canApply: Boolean get() = changed && text.isNotBlank() && !applying
}

/** State of the edit view in the string table dialog. */
class HermesStringEditor(
    private val scope: CoroutineScope,
    private val engine: StringPreviewEngine,
    private val io: CoroutineDispatcher,
    private val pause: Long = 200
) {
    private val _state = MutableStateFlow(HermesStringEditState())
    val state: StateFlow<HermesStringEditState> = _state.asStateFlow()

    private var job: Job? = null

    @Volatile private var token: Long? = null

    fun open(string: HermesString) {
        close()
        _state.value = HermesStringEditState(string = string, text = string.value)
        check(wait = 0)
    }

    fun edit(text: String) {
        if (_state.value.string == null || text == _state.value.text) return
        _state.update { it.copy(text = text, refusal = null) }
        check(pause)
    }

    /**
     * The first question about a bundle scans all of it. A question that is
     * replaced is therefore not cancelled in the engine, only its answer is
     * dropped: the scan is what the next one needs too.
     */
    private fun check(wait: Long) {
        job?.cancel()
        val string = _state.value.string ?: return
        val text = _state.value.text
        _state.update { it.copy(checking = true) }
        job = scope.launch {
            delay(wait)
            val answer = try {
                withContext(io) {
                    val asked = engine.newToken()
                    token = asked
                    engine.preview(string.id, text, asked)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                HermesStringPreview(error = e.message ?: "Cannot check this text")
            }
            _state.update { it.copy(preview = answer, checking = false) }
        }
    }

    fun applying() = _state.update { it.copy(applying = true, refusal = null) }

    fun refused(reason: String) = _state.update { it.copy(applying = false, refusal = reason) }

    /** Back to the list, or the dialog or the bundle is closed. */
    fun close() {
        job?.cancel()
        job = null
        token?.let(engine::cancel)
        token = null
        _state.value = HermesStringEditState()
    }
}
