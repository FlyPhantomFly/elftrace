package io.elftrace.app.viewmodel

import android.os.SystemClock
import android.view.KeyEvent
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** The shortcuts of an external keyboard, with the text for the system's shortcut list (Meta + /). */
enum class Shortcut(val label: String, val keyCode: Int) {
    Files("Files", KeyEvent.KEYCODE_1),
    Code("Code", KeyEvent.KEYCODE_2),
    Analysis("Analysis", KeyEvent.KEYCODE_3),
    Plugins("Plugins", KeyEvent.KEYCODE_4),
    Open("Open a file", KeyEvent.KEYCODE_O),
    Search("Search in the list or the code", KeyEvent.KEYCODE_F),
    GoTo("Go to an address", KeyEvent.KEYCODE_G),
    Copy("Copy the selected rows, or all the code", KeyEvent.KEYCODE_C),
    Patch("Assemble over the selected instruction", KeyEvent.KEYCODE_E),
    Bookmark("Bookmark the function", KeyEvent.KEYCODE_D);

    companion object {
        /** The shortcut of Ctrl and [keyCode]; every shortcut is Ctrl and one key. */
        fun of(keyCode: Int): Shortcut? = entries.firstOrNull { it.keyCode == keyCode }
    }
}

/** What a screen is asked to do; the one that shows the thing takes it. */
enum class KeyCommand(val lifetimeMs: Long) {
    OpenFile(2_000),
    SearchFunctions(2_000),
    SearchStrings(2_000),
    SearchCode(2_000),
    GoTo(2_000),

    // For what is on screen now: must not wait for a screen opened later.
    Copy(300),
    Patch(300)
}

/** Which file is open, as far as the shortcuts care. */
enum class OpenKind { None, Elf, Bundle }

/** Where a shortcut leads: a screen and a Code tab to show first (null: stay), then the command. */
data class KeyRoute(val screen: Screen? = null, val codeTab: Int? = null, val command: KeyCommand? = null)

/**
 * The route of [shortcut], or null where it has no meaning.
 *
 * @param beside the code is shown next to the lists, so no screen has to be left for it
 */
fun routeShortcut(
    shortcut: Shortcut,
    screen: Screen,
    codeTab: Int,
    analysisTab: Int,
    open: OpenKind,
    beside: Boolean
): KeyRoute? {
    val toCode = if (beside) null else Screen.Code
    val codeVisible = open != OpenKind.None && (beside || screen == Screen.Code)
    return when (shortcut) {
        Shortcut.Files -> KeyRoute(Screen.Files)
        Shortcut.Code -> KeyRoute(Screen.Code)
        Shortcut.Analysis -> KeyRoute(Screen.Analysis)
        Shortcut.Plugins -> KeyRoute(Screen.Plugins).takeIf { open != OpenKind.Bundle }
        Shortcut.Open -> KeyRoute(Screen.Files, command = KeyCommand.OpenFile)
        Shortcut.Search -> when {
            open == OpenKind.None -> null
            screen == Screen.Analysis && analysisTab == ANALYSIS_TAB_STRINGS ->
                KeyRoute(command = KeyCommand.SearchStrings)
            screen == Screen.Code && codeTab == CODE_TAB_DECOMPILE -> KeyRoute(command = KeyCommand.SearchCode)
            else -> KeyRoute(Screen.Files, command = KeyCommand.SearchFunctions)
        }
        Shortcut.GoTo -> when (open) {
            OpenKind.None -> null
            OpenKind.Elf -> KeyRoute(toCode, CODE_TAB_DISASM, KeyCommand.GoTo)
            // Functions of a bundle have ids, and the function search finds them.
            OpenKind.Bundle -> KeyRoute(Screen.Files, command = KeyCommand.SearchFunctions)
        }
        Shortcut.Copy -> KeyRoute(command = KeyCommand.Copy).takeIf { open != OpenKind.None }
        Shortcut.Patch ->
            KeyRoute(command = KeyCommand.Patch)
                .takeIf { open == OpenKind.Elf && codeVisible && codeTab == CODE_TAB_DISASM }
        Shortcut.Bookmark -> KeyRoute().takeIf { open == OpenKind.Elf }
    }
}

/** The Analysis tabs, by the numbers the view model keeps; the order on screen is the strip's. */
internal const val ANALYSIS_TAB_STRINGS = 0
internal const val ANALYSIS_TAB_EMULATE = 1
internal const val ANALYSIS_TAB_SECURITY = 2
internal const val ANALYSIS_TAB_SEARCH = 3
internal const val ANALYSIS_TAB_TOOLS = 4

internal const val CODE_TAB_DISASM = 0
internal const val CODE_TAB_DECOMPILE = 1

/**
 * Hands a command to the screen that can do it. The screen may still have to
 * be composed, so a command waits, but only for its lifetime: one that nobody
 * took must not go off later.
 */
class KeyCommands(private val clock: () -> Long = SystemClock::uptimeMillis) {
    class Pending internal constructor(val command: KeyCommand, internal val sent: Long)

    private val _pending = MutableStateFlow<Pending?>(null)
    val pending: StateFlow<Pending?> = _pending.asStateFlow()

    fun send(command: KeyCommand) {
        _pending.value = Pending(command, clock())
    }

    /** True for the one caller that gets to carry out [command]. */
    fun take(command: KeyCommand): Boolean {
        val pending = _pending.value ?: return false
        if (pending.command != command) return false
        return _pending.compareAndSet(pending, null) && clock() - pending.sent <= command.lifetimeMs
    }
}
