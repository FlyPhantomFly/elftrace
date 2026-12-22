package io.elftrace.app.viewmodel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class KeyCommandsTest {
    private var now = 1_000L
    private val commands = KeyCommands { now }

    private fun route(
        shortcut: Shortcut, screen: Screen = Screen.Files, codeTab: Int = 0, analysisTab: Int = 0,
        open: OpenKind = OpenKind.Elf, beside: Boolean = false
    ) = routeShortcut(shortcut, screen, codeTab, analysisTab, open, beside)

    @Test
    fun `search goes to what is on screen`() {
        assertEquals(KeyCommand.SearchFunctions, route(Shortcut.Search)?.command)
        assertEquals(KeyRoute(command = KeyCommand.SearchStrings), route(Shortcut.Search, Screen.Analysis))
        assertEquals(KeyRoute(command = KeyCommand.SearchCode), route(Shortcut.Search, Screen.Code, codeTab = 1))
        // Disasm and Emulate have no search: the functions are searched.
        val functions = KeyRoute(Screen.Files, command = KeyCommand.SearchFunctions)
        assertEquals(functions, route(Shortcut.Search, Screen.Code))
        assertEquals(functions, route(Shortcut.Search, Screen.Analysis, analysisTab = 1))
        assertNull(route(Shortcut.Search, open = OpenKind.None))
    }

    @Test
    fun `an address is asked for in the listing`() {
        assertEquals(KeyRoute(Screen.Code, 0, KeyCommand.GoTo), route(Shortcut.GoTo, codeTab = 3))
        assertEquals("the list stays", KeyRoute(null, 0, KeyCommand.GoTo), route(Shortcut.GoTo, beside = true))
        assertEquals(KeyCommand.SearchFunctions, route(Shortcut.GoTo, open = OpenKind.Bundle)?.command)
        assertNull(route(Shortcut.GoTo, open = OpenKind.None))
    }

    @Test
    fun `patching needs the listing in view`() {
        assertNull(route(Shortcut.Patch))
        assertEquals(KeyCommand.Patch, route(Shortcut.Patch, beside = true)?.command)
        assertEquals(KeyCommand.Patch, route(Shortcut.Patch, Screen.Code)?.command)
        assertNull(route(Shortcut.Patch, Screen.Code, codeTab = 1))
        assertNull(route(Shortcut.Patch, Screen.Code, open = OpenKind.Bundle))
    }

    @Test
    fun `a bundle has no plugins and no bookmarks`() {
        assertNull(route(Shortcut.Plugins, open = OpenKind.Bundle))
        assertNull(route(Shortcut.Bookmark, open = OpenKind.Bundle))
        assertEquals(Screen.Plugins, route(Shortcut.Plugins)?.screen)
    }

    @Test
    fun `every shortcut has a key of its own`() {
        assertEquals(Shortcut.entries.size, Shortcut.entries.map { it.keyCode }.toSet().size)
        Shortcut.entries.forEach { assertEquals(it, Shortcut.of(it.keyCode)) }
    }

    @Test
    fun `a command is carried out once`() {
        commands.send(KeyCommand.GoTo)
        assertFalse(commands.take(KeyCommand.Copy))
        assertTrue(commands.take(KeyCommand.GoTo))
        assertFalse(commands.take(KeyCommand.GoTo))
    }

    @Test
    fun `a command nobody took does not go off later`() {
        commands.send(KeyCommand.Copy)
        now += KeyCommand.Copy.lifetimeMs + 1
        assertFalse(commands.take(KeyCommand.Copy))
        assertNull(commands.pending.value)
    }
}
