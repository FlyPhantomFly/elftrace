package io.elftrace.app.ui

import com.google.gson.Gson
import io.elftrace.app.core.models.HermesDisassembly
import io.elftrace.app.core.models.HermesFunction
import io.elftrace.app.core.models.HermesFunctionCalls
import io.elftrace.app.core.models.HermesFunctionRef
import io.elftrace.app.core.models.HermesRow
import io.elftrace.app.core.models.HermesStringXref
import io.elftrace.app.ui.screens.callsSummary
import io.elftrace.app.ui.screens.stringCountLabel
import io.elftrace.app.viewmodel.hermesFunctionFromDisassembly
import io.elftrace.app.viewmodel.resolveHermesFunction
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * The string-xref wire is snake_case on the native side and typed on this side,
 * so a renamed field would silently blank the sheet instead of failing loudly.
 */
class HermesStringXrefTest {

    @Test
    fun xref_json_decodes_every_field() {
        val json = """
            [
              {"function_id":42,"name":"renderList",
               "offset":312,"function_offset":1024,"opcode":"LoadConstString"},
              {"function_id":7,"name":"func_7",
               "offset":8,"function_offset":256,"opcode":"GetByIdShort"}
            ]
        """.trimIndent()

        val xrefs = Gson().fromJson(json, Array<HermesStringXref>::class.java).toList()

        assertEquals(2, xrefs.size)
        assertEquals(42, xrefs[0].functionId)
        assertEquals("renderList", xrefs[0].name)
        assertEquals(312L, xrefs[0].offset)
        assertEquals(1024L, xrefs[0].functionOffset)
        assertEquals("LoadConstString", xrefs[0].opcode)
        // The jump needs the function's own offset, which is not the xref site.
        assertEquals(256L, xrefs[1].functionOffset)
        assertEquals(8L, xrefs[1].offset)
    }

    @Test
    fun an_empty_list_and_a_missing_field_still_decode() {
        assertEquals(0, Gson().fromJson("[]", Array<HermesStringXref>::class.java).size)

        val partial = Gson().fromJson(
            """[{"function_id":3,"opcode":"LoadConstString"}]""",
            Array<HermesStringXref>::class.java
        ).single()
        assertEquals(3, partial.functionId)
        assertEquals("", partial.name)
        assertEquals(0L, partial.offset)
        assertEquals(0L, partial.functionOffset)
    }

    /**
     * `hbcFunctionCalls0` answers with one object: the function, who creates it
     * as a closure, and the closures it creates. A renamed field would blank one
     * half of the sheet, so the wire is pinned here.
     */
    @Test
    fun function_calls_json_decodes_both_directions() {
        val json = """
            {"id":25350,"name":"func_25350",
             "callers":[
               {"function_id":12,"name":"global","offset":35,
                "function_offset":1024,"opcode":"CreateClosure"}
             ],
             "closures":[
               {"function_id":25351,"name":"func_25351","offset":64,
                "function_offset":393216,"opcode":"CreateAsyncClosure"},
               {"function_id":25360,"name":"func_25360","offset":96,
                "function_offset":393472,"opcode":"CreateGeneratorClosure"}
             ]}
        """.trimIndent()

        val calls = Gson().fromJson(json, HermesFunctionCalls::class.java)

        assertEquals(25350, calls.id)
        assertEquals("func_25350", calls.name)
        assertEquals(1, calls.callers.size)
        assertEquals(12, calls.callers[0].functionId)
        assertEquals("global", calls.callers[0].name)
        assertEquals(35L, calls.callers[0].offset)
        assertEquals(1024L, calls.callers[0].functionOffset)
        assertEquals("CreateClosure", calls.callers[0].opcode)
        assertEquals(listOf(25351, 25360), calls.closures.map { it.functionId })
        assertEquals(393216L, calls.closures[0].functionOffset)
        assertEquals("1 caller · 2 closures", callsSummary(calls))
    }

    @Test
    fun the_calls_summary_counts_singular_and_plural() {
        assertEquals(
            "0 callers · 0 closures",
            callsSummary(HermesFunctionCalls(id = 1))
        )
        assertEquals(
            "1 caller · 1 closure",
            callsSummary(
                HermesFunctionCalls(
                    id = 1,
                    callers = listOf(HermesFunctionRef(functionId = 2)),
                    closures = listOf(HermesFunctionRef(functionId = 3))
                )
            )
        )
    }

    @Test
    fun the_string_count_line_only_names_the_cut_when_there_is_one() {
        assertEquals("0 strings", stringCountLabel(0, 0))
        assertEquals("1 string", stringCountLabel(1, 1))
        assertEquals("500 of 4812 strings", stringCountLabel(500, 4812))
    }

    /**
     * Jumping a xref to `func_25350` used to resolve the function against the
     * 5,000-entry Files page only, so the target came back null and the Code
     * header said "No function selected" while Disasm showed its instructions.
     */
    @Test
    fun a_function_past_the_loaded_page_is_resolved_from_the_native_lookup() {
        val page = (0 until 5000).map { HermesFunction(id = it, name = "func_$it", offset = it * 16L, size = 16) }
        val target = HermesFunction(id = 25350, name = "func_25350", offset = 0x62C00, size = 96)
        var asked: String? = null

        val resolved = resolveHermesFunction(25350, "func_25350", page) { name ->
            asked = name
            target
        }

        assertEquals(target, resolved)
        assertEquals("func_25350", asked)
        // The header, `Edit HASM` and the Hex tab all key off this record.
        assertEquals(0x62C00L, resolved?.offset)
        assertEquals(96L, resolved?.size)
    }

    @Test
    fun a_function_on_the_loaded_page_never_costs_a_native_lookup() {
        val page = (0 until 3).map { HermesFunction(id = it, name = "func_$it", offset = it * 16L, size = 16) }

        val resolved = resolveHermesFunction(1, "func_1", page) {
            throw AssertionError("a page hit must not hit the native list")
        }

        assertEquals(1, resolved?.id)
        assertEquals(16L, resolved?.size)
    }

    @Test
    fun an_unnamed_xref_falls_through_to_the_disassembly_record() {
        assertNull(resolveHermesFunction(25350, "", listOf(HermesFunction(id = 0))) { null })
        assertNull(resolveHermesFunction(25350, null, emptyList()) { null })

        val dis = HermesDisassembly(
            id = 25350,
            name = "func_25350",
            baseOffset = 0x62C00,
            rows = listOf(
                HermesRow(offset = 0, size = 4, mnemonic = "LoadConstString"),
                HermesRow(offset = 4, size = 6, mnemonic = "Ret")
            )
        )
        val fn = hermesFunctionFromDisassembly(dis)

        assertEquals(25350, fn.id)
        assertEquals("func_25350", fn.name)
        assertEquals(0x62C00L, fn.offset)
        // Row offsets are body-relative; the last row closes the extent the Hex
        // tab reads up to.
        assertEquals(10L, fn.size)
    }
}
