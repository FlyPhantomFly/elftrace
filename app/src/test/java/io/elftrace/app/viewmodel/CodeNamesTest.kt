package io.elftrace.app.viewmodel

import androidx.compose.ui.text.LinkAnnotation
import io.elftrace.app.core.models.ElfInfo
import io.elftrace.app.core.models.ElfSectionDTO
import io.elftrace.app.core.models.SymsDTO
import io.elftrace.app.ui.screens.highlightPseudoC
import io.elftrace.app.ui.theme.DarkThemeColors
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CodeNamesTest {
    private val names = CodeNames.of(
        ElfInfo(
            syms = listOf(
                SymsDTO(sym = "memcpy", value = 0),
                SymsDTO(sym = "_ZN3app4initEv", value = 0x1100),
                SymsDTO(sym = "table", value = 0x9000)
            ),
            sections = listOf(ElfSectionDTO(name = ".text", vaddr = 0x1000, size = 0x1000, flags = "AX"))
        )
    )

    @Test
    fun `a function is found by its symbol or its address`() {
        assertEquals(0x1100L, names.find("_ZN3app4initEv")?.address)
        assertEquals(0x1F40L, names.find("sub_00001F40")?.address)
    }

    @Test
    fun `imports, data and other words are not functions`() {
        listOf("memcpy", "table", "sub_00009000", "sub_1F40", "param_1", "while").forEach { assertNull(it, names.find(it)) }
    }

    @Test
    fun `an exported function wins over its import stub, wherever the linker put it`() {
        for (plt in listOf(0x0800L, 0x3000L)) {
            val names = CodeNames.of(
                ElfInfo(
                    syms = listOf(SymsDTO(sym = "f", value = 0x1100), SymsDTO(sym = "f", value = plt), SymsDTO(sym = "puts", value = plt + 16)),
                    sections = listOf(
                        ElfSectionDTO(name = ".text", vaddr = 0x1000, size = 0x1000, flags = "AX"),
                        ElfSectionDTO(name = ".plt", vaddr = plt, size = 0x40, flags = "AX")
                    )
                )
            )
            assertEquals(0x1100L, names.find("f")?.address)
            assertEquals("an import only has its stub", plt + 16, names.find("puts")?.address)
        }
    }

    @Test
    fun `only the names in code become links`() {
        val asked = mutableListOf<CodeName>()
        val code = "/* _ZN3app4initEv */\nint x = _ZN3app4initEv(\"sub_00001100\"); // sub_00001100\n  sub_00001F40(x);"
        val text = highlightPseudoC(code, "", DarkThemeColors, names = names) { asked += it }
        val links = text.getLinkAnnotations(0, text.length)
        assertEquals(
            listOf("_ZN3app4initEv", "sub_00001F40"),
            links.map { text.text.substring(it.start, it.end) }
        )
        (links[1].item as LinkAnnotation.Clickable).let { it.linkInteractionListener?.onClick(it) }
        assertEquals(listOf(CodeName(0x1F40, "sub_00001F40")), asked)
    }
}
