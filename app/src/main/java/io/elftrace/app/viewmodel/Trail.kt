package io.elftrace.app.viewmodel

import android.os.SystemClock
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/** Where the user was: a screen with its tab, and the code that was open. */
data class Place(
    val screen: Screen,
    val codeTab: Int = 0,
    val analysisTab: Int = ANALYSIS_TAB_TOOLS,
    val address: Long = 0,
    val name: String = "",
    /** The address the reader had scrolled to in that function. */
    val row: Long = 0,
    /** The function's number in a Hermes bundle; null for a library. */
    val bundleFunction: Int? = null
) {
    val hasCode: Boolean get() = address != 0L || bundleFunction != null

    fun sameCode(other: Place) = address == other.address && bundleFunction == other.bundleFunction
}

data class TrailState(val back: List<Place> = emptyList(), val forward: List<Place> = emptyList()) {
    /** Steps through code, whatever screens lie between them. */
    fun canStepBack(here: Place) = back.any { it.hasCode && !it.sameCode(here) }

    fun canStepForward(here: Place) = forward.any { it.hasCode && !it.sameCode(here) }
}

/**
 * The one history behind every way back. A jump remembers the place it left;
 * one jump often changes the function and the screen in two calls, and these
 * count as one step.
 */
class Trail(private val clock: () -> Long = SystemClock::uptimeMillis) {
    private val _state = MutableStateFlow(TrailState())
    val state: StateFlow<TrailState> = _state.asStateFlow()
    private var left = Long.MIN_VALUE / 2

    /** The user leaves [here] by a jump. */
    @Synchronized
    fun leave(here: Place) {
        val now = clock()
        if (now - left < ONE_JUMP_MS) return
        left = now
        _state.update { state ->
            if (state.back.lastOrNull() == here) {
                state.copy(forward = emptyList())
            } else {
                TrailState((state.back + here).takeLast(DEPTH))
            }
        }
    }

    /**
     * The user picked the screen [to] in the navigation. Going to and fro
     * between two screens does not pile up steps.
     */
    @Synchronized
    fun choose(here: Place, to: Screen) {
        val last = _state.value.back.lastOrNull()
        if (last != null && last.screen == to && last.sameCode(here)) {
            _state.update { it.copy(back = it.back.dropLast(1)) }
        } else {
            left = Long.MIN_VALUE / 2
            leave(here)
            // What the user opens next is a jump of its own.
            left = Long.MIN_VALUE / 2
        }
    }

    /** The place before [here], or null at the start. */
    @Synchronized
    fun back(here: Place): Place? = pop(here, { back }) { rest, place ->
        TrailState(rest, (forward + place).takeLast(DEPTH))
    }

    @Synchronized
    fun forward(here: Place): Place? = pop(here, { forward }) { rest, place ->
        TrailState((back + place).takeLast(DEPTH), rest)
    }

    /** [back] to the last place that showed other code; places without are passed over. */
    @Synchronized
    fun codeBack(here: Place): Place? {
        if (!_state.value.canStepBack(here)) return null
        var at = here
        while (true) {
            at = back(at) ?: return null
            if (at.hasCode && !at.sameCode(here)) return at
        }
    }

    @Synchronized
    fun codeForward(here: Place): Place? {
        if (!_state.value.canStepForward(here)) return null
        var at = here
        while (true) {
            at = forward(at) ?: return null
            if (at.hasCode && !at.sameCode(here)) return at
        }
    }

    /** Another file is open: only places without code of the old one stay. */
    @Synchronized
    fun newFile(keep: Place?) {
        left = clock()
        _state.value = TrailState(listOfNotNull(keep?.copy(address = 0, name = "", row = 0, bundleFunction = null)))
    }

    /** The code places visited last, newest first, each once. */
    fun recent(here: Place, limit: Int = 12): List<Place> =
        (_state.value.forward + _state.value.back).asReversed()
            .filter { it.hasCode && !it.sameCode(here) }
            .distinctBy { it.address to it.bundleFunction }
            .take(limit)

    private fun pop(
        here: Place,
        from: TrailState.() -> List<Place>,
        rest: TrailState.(List<Place>, Place) -> TrailState
    ): Place? {
        val list = _state.value.from()
        val place = list.lastOrNull() ?: return null
        _state.update { it.rest(list.dropLast(1), here) }
        return place
    }

    private companion object {
        const val DEPTH = 64

        /** Two navigations closer together than a hand can make them. */
        const val ONE_JUMP_MS = 250L
    }
}
