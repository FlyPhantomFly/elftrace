package io.elftrace.app.ui.components

import io.elftrace.app.core.models.ElfInfo
import io.elftrace.app.core.models.ElfSectionDTO
import io.elftrace.app.core.models.addressHex
import io.elftrace.app.core.models.hexQueryOf
import io.elftrace.app.ui.screens.plural
import io.elftrace.app.ui.screens.pluralNoun
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EmulationTextTest {
    @Test
    fun knownStopReasonsBecomeSentences() {
        assertEquals("Returned normally", prettyStopReason("returned"))
        assertEquals("Stopped on unmapped memory", prettyStopReason("unmapped_access"))
        assertEquals("Stopped at the instruction limit", prettyStopReason("instruction_limit"))
        assertEquals("Stopped on an unknown branch", prettyStopReason("bad_branch"))
        assertEquals("The program would have terminated here", prettyStopReason("aborted"))
        assertEquals(
            "Stopped on a JNI call the host cannot make",
            prettyStopReason("jni_unsupported")
        )
        assertEquals("Stopped at the time limit", prettyStopReason("timeout"))
    }

    @Test
    fun engineErrorPrefixesAndCapsReadCleanly() {
        assertEquals("Stopped reading unmapped memory", prettyStopReason("error: READ_UNMAPPED"))
        assertEquals("Stopped writing unmapped memory", prettyStopReason("error: WRITE_UNMAPPED"))
        assertEquals(
            "Stopped on an instruction the CPU rejects",
            prettyStopReason("error: INSN_INVALID")
        )
        assertEquals("Stopped on a CPU exception", prettyStopReason("EXCEPTION"))
    }

    @Test
    fun anUnknownReasonIsStillReadable() {
        assertEquals("some new reason", prettyStopReason("SOME_NEW_REASON"))
        assertEquals("plain text", prettyStopReason("plain text"))
    }

    @Test
    fun onlyFaultsReadAsFaults() {
        assertTrue(isFaultStop("error: READ_UNMAPPED"))
        assertTrue(isFaultStop("error: WRITE_UNMAPPED"))
        assertTrue(isFaultStop("error: INSN_INVALID"))
        assertTrue(isFaultStop("EXCEPTION"))
        assertTrue(isFaultStop("unmapped_access"))
        assertTrue(isFaultStop("bad_branch"))
        assertFalse(isFaultStop("returned"))
        assertFalse(isFaultStop("instruction_limit"))
        assertFalse(isFaultStop("timeout"))
        assertFalse(isFaultStop("aborted"))
        assertFalse(isFaultStop("jni_unsupported"))
    }

    @Test
    fun theStopLineCarriesTheFaultAddress() {
        assertEquals(
            "Stopped reading unmapped memory at 0x28",
            stopLine("error: READ_UNMAPPED", 0x28)
        )
        assertEquals("Stopped on unmapped memory at 0x0", stopLine("unmapped_access", 0))
        assertEquals(
            "a clean finish has no fault to place",
            "Returned normally",
            stopLine("returned", 0x28)
        )
        assertEquals("Stopped reading unmapped memory", stopLine("error: READ_UNMAPPED", null))
    }

    @Test
    fun aNoteKeepsOnlyItsFirstSentence() {
        assertEquals(
            "The read at 0x28 is a null pointer: no arguments were given, so this/self (x0) is 0, 0x28 past it.",
            terseNote(
                "The read at 0x28 is a null pointer: no arguments were given, so this/self (x0) is 0, " +
                    "0x28 past it. C++ methods need the object as the first argument and a free function " +
                    "that takes a struct or buffer needs one too; a pointer from a live process is the " +
                    "only way past this"
            )
        )
        assertEquals(
            "construct_this: no argument-less C++ constructor in the symbol table for 0x20960c, so this/self stays null.",
            terseNote(
                "construct_this: no argument-less C++ constructor in the symbol table for 0x20960c, " +
                    "so this/self stays null"
            )
        )
        assertEquals("Single sentence.", terseNote("  Single   sentence  "))
    }

    @Test
    fun aNoteThatRepeatsARowIsNotShownAgain() {
        val refusal = "JNI function slot 29 is not available in the emulator: it needs a real class, " +
            "method or object from a live JVM"
        assertEquals(emptyList<String>(), novelNotes(listOf(refusal), listOf(refusal)))
    }

    @Test
    fun repeatedNotesKeepOnlyTheirFirstLine() {
        assertEquals(
            listOf("First note.", "Second note."),
            novelNotes(listOf("First note.", "First note.  ", "Second note."))
        )
    }

    @Test
    fun aNotServicedNoteIsDroppedWhenTheTraceShowsThatCall() {
        val signal = "signal is not serviced; it returns 0."
        val prctl = "prctl is not serviced; it returns 0."
        assertEquals(
            emptyList<String>(),
            novelNotes(listOf(signal, prctl), calledSymbols = setOf("signal", "prctl"))
        )
        assertEquals(
            listOf(signal),
            novelNotes(listOf(signal), calledSymbols = setOf("prctl"))
        )
        assertEquals(listOf(signal), novelNotes(listOf(signal)))
    }

    @Test
    fun aProseNoteNeverEmphasisesItsFirstWord() {
        // "the guest called ..." looked like a symbol after the 2.0 restyle.
        assertEquals(
            "" to "the guest called __android_log_assert.",
            noteSubject("the guest called __android_log_assert.")
        )
        assertEquals(
            "" to "The guest called __android_log_assert.",
            noteSubject("The guest called __android_log_assert.")
        )
    }

    @Test
    fun aNoteSplitsIntoItsLeadingSymbol() {
        assertEquals(
            "signal" to "is not serviced; it returns 0.",
            noteSubject("signal is not serviced; it returns 0.")
        )
        assertEquals(
            "dlopen" to "-> 1 (synthetic handle).",
            noteSubject("dlopen -> 1 (synthetic handle).")
        )
        assertEquals(
            "__system_property_get" to "is not serviced; it returns 0.",
            noteSubject("__system_property_get is not serviced; it returns 0.")
        )
        assertEquals("" to "The guest called __android_log_assert.", noteSubject("The guest called __android_log_assert."))
    }

    @Test
    fun matchCountsUseTheRightPlural() {
        assertEquals("1 MATCH", plural(1, "match", "matches").uppercase())
        assertEquals("2 MATCHES", plural(2, "match", "matches").uppercase())
        assertEquals("0 MATCHES", plural(0, "match", "matches").uppercase())
        assertEquals("1 plugin", plural(1, "plugin"))
        assertEquals("3 plugins", plural(3, "plugin"))
    }

    @Test
    fun countLabelsAgreeWithTheirNouns() {
        assertEquals("1 block", plural(1, "block"))
        assertEquals("8 blocks", plural(8, "block"))
        assertEquals("1 byte", plural(1L, "byte"))
        assertEquals("172 bytes", plural(172L, "byte"))
        assertEquals("1 target", plural(1, "target"))
        assertEquals("24 targets", plural(24, "target"))
        assertEquals("1 caller", plural(1, "caller"))
        assertEquals("8 callers", plural(8, "caller"))
        assertEquals("1 dep", plural(1, "dep"))
        assertEquals("12 deps", plural(12, "dep"))
        assertEquals("31,428 strings", plural(31_428, "string"))
        assertEquals("FINDING", pluralNoun(1, "finding").uppercase())
        assertEquals("FINDINGS", pluralNoun(69, "finding").uppercase())
        assertEquals("RULE", pluralNoun(1, "rule").uppercase())
        assertEquals("RULES", pluralNoun(8, "rule").uppercase())
    }

    private fun image(vararg sections: ElfSectionDTO) = ElfInfo(sections = sections.toList())

    @Test
    fun executableSectionsAreMatchedUpToButNotIncludingTheirEnd() {
        val info = image(
            ElfSectionDTO(name = ".text", flags = "AX", vaddr = 0x1000, size = 0x100),
            ElfSectionDTO(name = ".data", flags = "WA", vaddr = 0x2000, size = 0x100)
        )
        assertTrue(info.isExecutable(0x1000))
        assertTrue(info.isExecutable(0x10FF))
        assertFalse("the end address belongs to the next section", info.isExecutable(0x1100))
        assertFalse(info.isExecutable(0x2000))
    }

    @Test
    fun anImageWithNoExecutableFlagsTreatsEveryAddressAsACandidate() {
        val info = image(ElfSectionDTO(name = ".data", flags = "WA", vaddr = 0x2000, size = 0x100))
        assertTrue(info.isExecutable(0x2000))
        assertTrue(info.isExecutable(0x9000))
        assertTrue(image().isExecutable(0x9000))
    }

    @Test
    fun onlyATypedHexPrefixIsReadAsAnAddress() {
        assertEquals("7F1", hexQueryOf(" 0x7F1 "))
        assertEquals("10", hexQueryOf("10"))
        assertNull("a name can never match a hex address", hexQueryOf("printf"))
        assertNull(hexQueryOf(""))
        assertNull(hexQueryOf("0x"))
    }

    @Test
    fun addressesFormatInAsciiHexWhateverTheDeviceLocale() {
        assertEquals("00000028", addressHex(0x28))
        assertEquals("7F1234567890", addressHex(0x7F1234567890))
        val previous = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("ar-EG"))
            assertEquals(
                "the same digits the user types",
                "00000028",
                addressHex(0x28)
            )
        } finally {
            Locale.setDefault(previous)
        }
    }

    @Test
    fun `a buffer reads as text when it is text`() {
        assertEquals("\"hi\"", bufferText("68690000"))
        assertEquals("68 00 69", bufferText("680069"))
        assertEquals("00 00", bufferText("0000"))
    }
}
