package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.ElfInfo
import io.elftrace.app.core.models.PluginFinding
import io.elftrace.app.core.models.RadarFinding
import io.elftrace.app.core.models.RadarReport
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AnalysisReportTest {
    private val data = ReportData(
        fileName = "lib<x>&\"y\".so",
        version = "9.9",
        generated = "today",
        info = ElfInfo(e_machine = 183, entry = 0x1234),
        radar = RadarReport(
            total_findings = 1,
            radar_score = 30,
            findings = listOf(RadarFinding("anti-debug", "ptrace", 0x40, "ptrace", "HIGH", "calls <ptrace>"))
        ),
        findings = listOf("100% <script>" to PluginFinding(rule_name = "rule %s", address = 0x80)),
        journal = listOf(
            ELFTraceViewModel.JournalRow(0x100, "quick", byteArrayOf(1, -1), byteArrayOf(0x1f, 0x20), 0)
        )
    )

    @Test
    fun `markdown carries every part with formatted addresses`() {
        val text = markdownReport(data)
        assertTrue(text, "- Entry: 0x00001234" in text)
        assertTrue(text, "AArch64 (64-bit)" in text)
        assertTrue(text, "## Anti-analysis radar: 30/100" in text)
        assertTrue(text, "[100% <script>] **rule %s** (INFO) at 0x00000080" in text)
        assertTrue(text, "0x00000100 · quick · before 01 ff → after 1f 20" in text)
    }

    @Test
    fun `html escapes what came from the file and formats addresses`() {
        val html = htmlReport(data)
        assertFalse(html, "<script>" in html)
        assertFalse(html, "lib<x>" in html)
        assertTrue(html, "lib&lt;x&gt;&amp;&quot;y&quot;.so" in html)
        assertTrue(html, "100% &lt;script&gt;" in html)
        assertTrue(html, "<code>0x00000100</code>" in html)
        assertFalse("no unformatted placeholder", "%08X" in html)
    }

    @Test
    fun `an empty analysis still makes a report`() {
        val empty = data.copy(info = null, radar = null, findings = emptyList(), journal = emptyList())
        assertTrue("unknown" in markdownReport(empty))
        assertFalse("Patch journal" in htmlReport(empty))
    }
}
