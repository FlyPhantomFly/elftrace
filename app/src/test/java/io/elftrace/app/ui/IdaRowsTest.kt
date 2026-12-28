package io.elftrace.app.ui

import io.elftrace.app.core.models.FullListing
import io.elftrace.app.core.models.Instruction
import io.elftrace.app.core.models.ListingData
import io.elftrace.app.core.models.ListingHeader
import io.elftrace.app.ui.screens.IdaRow
import io.elftrace.app.ui.screens.collapseRows
import io.elftrace.app.ui.screens.idaComment
import io.elftrace.app.ui.screens.onPage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Which lines of an IDA view page are shown. */
class IdaRowsTest {
    private val headers = listOf(ListingHeader(0x10, "f"), ListingHeader(0x20, "g")).associateBy { it.address }
    private val rows: List<IdaRow> = listOf<IdaRow>(
        IdaRow.Code(Instruction(0x10)),
        IdaRow.Code(Instruction(0x14)),
        IdaRow.Code(Instruction(0x20)),
        IdaRow.Code(Instruction(0x24)),
        IdaRow.Data(ListingData(0x30, "string", "s")),
        IdaRow.Code(Instruction(0x40))
    )

    private fun shown(vararg closed: Long) = collapseRows(rows, headers, closed.toSet()).map { it.address }

    @Test
    fun `a collapsed function keeps its first line, which opens it again`() {
        assertEquals(listOf<Long>(0x10, 0x20, 0x24, 0x30, 0x40), shown(0x10))
        assertEquals(listOf<Long>(0x10, 0x14, 0x20, 0x30, 0x40), shown(0x20))
        assertEquals(listOf<Long>(0x10, 0x20, 0x30, 0x40), shown(0x10, 0x20))
        assertEquals(rows.map { it.address }, shown())
    }

    @Test
    fun `a page holds the addresses up to where the next one starts`() {
        val page = FullListing(next = 0x100)
        assertTrue(onPage(page, 0x10, 0x10))
        assertTrue(onPage(page, 0x10, 0xff))
        assertFalse(onPage(page, 0x10, 0x100))
        assertFalse(onPage(page, 0x10, 0x0f))
        assertTrue("the last page has no end", onPage(FullListing(), 0x10, Long.MAX_VALUE))
    }

    @Test
    fun `a comment that only repeats the branch target is not shown twice`() {
        assertNull(idaComment("; leaf", "leaf"))
        assertNull(idaComment(null, "leaf"))
        assertNull(idaComment("; ", null))
        assertEquals("puts", idaComment("; puts", "loc_000007A0"))
        assertEquals("loop", idaComment("; loop", null))
    }
}
