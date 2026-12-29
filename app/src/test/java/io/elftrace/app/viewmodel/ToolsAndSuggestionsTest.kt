package io.elftrace.app.viewmodel

import androidx.test.core.app.ApplicationProvider
import io.elftrace.app.core.models.ElfInfo
import io.elftrace.app.core.models.SymsDTO
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class ToolsAndSuggestionsTest {
    @Test
    fun `every tool can be reached and only where it works`() {
        assertEquals(Tool.entries, toolsFor(OpenKind.Elf, hasPackage = true))
        assertEquals(Tool.entries - Tool.NativeLinks, toolsFor(OpenKind.Elf, hasPackage = false))
        assertEquals(listOf(Tool.CompareBuilds), toolsFor(OpenKind.Bundle, hasPackage = false))
        assertEquals(listOf(Tool.NativeLinks), toolsFor(OpenKind.None, hasPackage = true))
        assertEquals(emptyList<Tool>(), toolsFor(OpenKind.None, hasPackage = false))
    }

    private fun library(functions: Int, natives: Int = 0) = ElfInfo(
        syms = List(functions) { SymsDTO(sym = "f$it", value = 16L * (it + 1)) } +
            List(natives) { SymsDTO(sym = "Java_a_b_m$it", value = 0x9000L + it) }
    )

    @Test
    fun `suggestions fit the library`() {
        val unity = suggestionsFor(library(500), "libil2cpp.so", hasPackage = false)
        assertEquals(SuggestionTarget.OpenTool(Tool.Il2Cpp), unity.first().target)
        val flutter = suggestionsFor(library(4), "libapp.so", hasPackage = true)
        assertEquals(SuggestionTarget.AnalysisTab(ANALYSIS_TAB_STRINGS), flutter.first().target)
        assertTrue(flutter.any { it.target == SuggestionTarget.OpenTool(Tool.Recover) })
        val jni = suggestionsFor(library(500, natives = 1), "libx.so", hasPackage = true)
        assertEquals("1 native method called from Java", jni.first().text)
        assertTrue(jni.none { it.target == SuggestionTarget.OpenTool(Tool.Recover) })
        assertEquals(3, suggestionsFor(library(3, natives = 2), "libil2cpp.so", hasPackage = true).size)
    }

    @Test
    fun `the last place survives the end of the app`() {
        val store = LastPlaceStore(ApplicationProvider.getApplicationContext())
        assertNull(store.load())
        val place = LastPlace("key", Screen.Code, 1, ANALYSIS_TAB_STRINGS, "main", 7)
        store.save(place)
        assertEquals(place, LastPlaceStore(ApplicationProvider.getApplicationContext()).load())
        store.save(place.copy(bundleFunction = null, screen = Screen.Plugins))
        assertEquals(place.copy(bundleFunction = null, screen = Screen.Plugins), store.load())
        store.clear()
        assertNull(store.load())
    }
}
