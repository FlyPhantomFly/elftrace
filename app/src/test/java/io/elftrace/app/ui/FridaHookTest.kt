package io.elftrace.app.ui

import io.elftrace.app.core.models.ElfInfo
import io.elftrace.app.core.models.SymsDTO
import io.elftrace.app.ui.screens.generateFridaHook
import io.elftrace.app.ui.screens.isThumbCode
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FridaHookTest {
    @Test
    fun `the hook uses the calls Frida 17 has`() {
        val script = generateFridaHook("libdemo.so", "leaf", 0x5C4)
        assertTrue("var lib = Process.findModuleByName(moduleName);" in script)
        assertTrue("var target = lib.base.add(0x5C4);" in script)
        // Removed in Frida 17.
        val removed = Regex("""Module\.(find|get)(BaseAddress|ExportByName|SymbolByName)|Module\.enumerate|Memory\.(read|write)""")
        assertFalse(removed.containsMatchIn(script))
    }

    @Test
    fun `a Thumb function is hooked at its odd address`() {
        assertTrue("lib.base.add(0x5C4).add(1);" in generateFridaHook("libdemo", "leaf", 0x5C4, thumb = true))
        assertTrue("var moduleName = \"libdemo.so\";" in generateFridaHook("libdemo", "leaf", 0x5C4))
    }

    @Test
    fun `names with quotes and backslashes stay one string`() {
        val script = generateFridaHook("lib\"a.so", "operator\"\"_s<int>\\x", 0x10)
        assertTrue(script, "var moduleName = \"lib\\\"a.so\";" in script)
        assertTrue(script, "var name = \"operator\\\"\\\"_s<int>\\\\x\";" in script)
    }

    @Test
    fun `Thumb mode comes from the symbol the address falls under`() {
        val info = ElfInfo(
            e_machine = 40,
            syms = listOf(SymsDTO(sym = "arm", value = 0x100), SymsDTO(sym = "thumb", value = 0x200, thumb = true))
        )
        assertFalse(isThumbCode(info, 0x104))
        assertTrue(isThumbCode(info, 0x200))
        assertTrue(isThumbCode(info, 0x20A))
        assertFalse("nothing names it", isThumbCode(info, 0x80))
        assertFalse("not 32-bit ARM", isThumbCode(info.copy(e_machine = 183), 0x200))
        assertFalse(isThumbCode(null, 0x200))
    }
}
