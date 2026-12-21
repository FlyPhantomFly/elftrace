package io.elftrace.app.core.models

import com.google.gson.Gson
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The diff report is snake_case on the wire and camelCase here. */
class BuildDiffModelsTest {

    @Test
    fun the_report_decodes_its_fields() {
        val json = """
            {"old":{"path":"cache/libdemo-v1.so","arch":"aarch64","function_count":4,"named":4},
             "new":{"path":"cache/libdemo-v2.so","arch":"aarch64","function_count":4,"named":4},
             "matched":3,"unchanged":1,"changed":1,"added":1,"removed":1,
             "offset":0,"returned":4,"total_functions":4,"truncated":false,
             "functions":[
               {"status":"changed","name":"changed","match_reason":"name",
                "similarity":0.15,"block_similarity":0.0,"string_similarity":1.0,
                "call_similarity":0.0,
                "old":{"address":"0x1","name":"changed","size":8,"thumb":false,
                  "blocks":1,"strings":0,"calls":1},
                "new":{"address":"0x2","name":"changed","size":24,"thumb":false,
                  "blocks":1,"strings":0,"calls":0},
                "strings_added":["after"],"strings_removed":["before"],
                "calls_added":["helper"],"calls_removed":[],
                "blocks_added":1,"blocks_removed":1,"detail_truncated":false,
                "detail":[{"kind":"old","old":{"address":"0x1","text":"add w0, w0, #1"}},
                          {"kind":"new","new":{"address":"0x2","text":"ret"}}]},
               {"status":"unchanged","name":"same","match_reason":"body","similarity":1.0}
             ]}
        """.trimIndent()

        val report = Gson().fromJson(json, BuildDiffReport::class.java)

        assertEquals(4, report.old.functionCount)
        assertEquals("cache/libdemo-v2.so", report.new.path)
        assertEquals(1, report.changed)
        assertEquals(1, report.added)
        assertEquals(1, report.removed)
        assertEquals(4, report.totalFunctions)
        assertEquals(2, report.functions.size)
        val changed = report.functions.first()
        assertEquals("changed", changed.status)
        assertEquals("name", changed.matchReason)
        assertEquals(0.15, changed.similarity, 1e-9)
        assertEquals("0x1", changed.old?.address)
        assertEquals(8L, changed.old?.size)
        assertEquals(24L, changed.new?.size)
        assertEquals(1, changed.stringsAdded.size)
        assertEquals(1, changed.callsAdded.size)
        assertEquals(1, changed.blocksAdded)
        assertEquals(2, changed.detail.size)
        assertEquals("old", changed.detail[0].kind)
        assertEquals("add w0, w0, #1", changed.detail[0].old?.text)
        assertEquals("ret", changed.detail[1].new?.text)
        assertEquals("unchanged", report.functions[1].status)
        assertTrue(report.functions[1].detail.isEmpty())
    }

    @Test
    fun missing_fields_still_decode() {
        val report = Gson().fromJson("""{"total_functions":0}""", BuildDiffReport::class.java)
        assertEquals(0, report.totalFunctions)
        assertTrue(report.functions.isEmpty())
        assertNull(report.error)
    }
}
