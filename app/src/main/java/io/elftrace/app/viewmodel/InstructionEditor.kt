package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.PatchIdea
import io.elftrace.app.core.models.PatchPreview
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

/** The two questions the editor asks the open library. Both return quickly. */
interface AssemblyEngine {
    fun preview(address: Long, text: String): PatchPreview
    fun ideas(address: Long): List<PatchIdea>
}

data class InstructionEditorState(
    /** The Assemble dialog is on screen. */
    val visible: Boolean = false,
    val address: Long = 0,
    val text: String = "",
    /** The answer for [text]; the one before it stays while the next is awaited. */
    val preview: PatchPreview? = null,
    /** [preview] belongs to an older [text]. */
    val checking: Boolean = false,
    val applying: Boolean = false,
    /** What suits the instruction at [ideasFor]. */
    val ideas: List<PatchIdea> = emptyList(),
    val ideasFor: Long? = null
) {
    val canApply: Boolean get() = !checking && !applying && preview?.plan != null
}

/** State of the Assemble dialog and of the patch choices for one instruction. */
class InstructionEditor(
    private val scope: CoroutineScope,
    private val engine: AssemblyEngine,
    private val io: CoroutineDispatcher,
    private val pause: Long = 150
) {
    private val _state = MutableStateFlow(InstructionEditorState())
    val state: StateFlow<InstructionEditorState> = _state.asStateFlow()

    private var previewJob: Job? = null
    private var ideasJob: Job? = null

    /** The instruction sheet opened on [address]. */
    fun select(address: Long) {
        ideasJob?.cancel()
        _state.update { it.copy(ideas = emptyList(), ideasFor = address) }
        ideasJob = scope.launch {
            val ideas = try {
                withContext(io) { engine.ideas(address) }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // The four general choices are still there.
                emptyList()
            }
            _state.update { if (it.ideasFor == address) it.copy(ideas = ideas) else it }
        }
    }

    fun open(address: Long, text: String) {
        _state.update { it.copy(visible = true, address = address, text = text, preview = null, applying = false) }
        check(text, wait = 0)
    }

    fun edit(text: String) {
        if (text == _state.value.text) return
        _state.update { it.copy(text = text) }
        check(text, pause)
    }

    private fun check(text: String, wait: Long) {
        previewJob?.cancel()
        if (text.isBlank()) {
            _state.update { it.copy(preview = null, checking = false) }
            return
        }
        val address = _state.value.address
        _state.update { it.copy(checking = true) }
        previewJob = scope.launch {
            delay(wait)
            val answer = try {
                withContext(io) { engine.preview(address, text) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                PatchPreview(error = e.message ?: "Cannot assemble this")
            }
            _state.update { it.copy(preview = answer, checking = false) }
        }
    }

    fun applying() = _state.update { it.copy(applying = true) }

    /** The patch was refused; the dialog stays open with the reason. */
    fun refused(reason: String) =
        _state.update { it.copy(applying = false, preview = PatchPreview(error = reason)) }

    fun hide() {
        previewJob?.cancel()
        _state.update { it.copy(visible = false, preview = null, checking = false, applying = false) }
    }

    /** Another library is open, or none. */
    fun reset() {
        previewJob?.cancel()
        ideasJob?.cancel()
        _state.value = InstructionEditorState()
    }
}
