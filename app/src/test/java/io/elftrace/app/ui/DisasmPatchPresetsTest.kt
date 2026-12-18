package io.elftrace.app.ui

import io.elftrace.app.ui.screens.isReturnInstruction
import io.elftrace.app.ui.screens.patchPresetsFor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DisasmPatchPresetsTest {

    @Test
    fun `ret and its aliases are returns`() {
        assertTrue(isReturnInstruction("ret", ""))
        assertTrue(isReturnInstruction("retq", ""))
        assertTrue(isReturnInstruction("bx", "lr"))
        assertTrue(isReturnInstruction("pop", "{r4, pc}"))
        assertTrue(isReturnInstruction("mov", "pc, lr"))
    }

    @Test
    fun `calls and plain instructions are not returns`() {
        assertFalse(isReturnInstruction("bl", "#0x458410"))
        assertFalse(isReturnInstruction("blx", "r3"))
        assertFalse(isReturnInstruction("mov", "w0, #0x1"))
        assertFalse(isReturnInstruction("bx", "r3"))
    }

    @Test
    fun `every instruction offers the four presets in one order`() {
        val expected = listOf(1, 3, 2, 4)
        assertEquals(expected, patchPresetsFor(true).map { it.first })
        assertEquals(expected, patchPresetsFor(false).map { it.first })
        assertEquals(listOf("NOP", "False", "True", "Void"), patchPresetsFor(false).map { it.second })
    }
}
