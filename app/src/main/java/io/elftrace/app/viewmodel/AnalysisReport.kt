package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.ElfInfo
import io.elftrace.app.core.models.PluginFinding
import io.elftrace.app.core.models.RadarReport

/** Plugin findings a report lists at most. */
private const val REPORT_FINDINGS = 300

/** What the exported analysis report says, gathered before it is written. */
internal data class ReportData(
    val fileName: String,
    val version: String,
    val generated: String,
    val info: ElfInfo?,
    val radar: RadarReport?,
    /** Each finding with the plugin that made it. */
    val findings: List<Pair<String, PluginFinding>>,
    val journal: List<ELFTraceViewModel.JournalRow>
)

private fun address(value: Long) = "0x%08X".format(value)

private fun bytes(value: ByteArray, limit: Int) = value.joinToString(" ") { "%02x".format(it) }.take(limit)

private fun architecture(info: ElfInfo?): String {
    val name = when (info?.e_machine) {
        3 -> "x86"
        40 -> "ARM"
        62 -> "x86-64"
        183 -> "AArch64"
        null -> "unknown"
        else -> "machine ${info.e_machine}"
    }
    return if (info == null) name else "$name (${if (info.is_64) "64-bit" else "32-bit"})"
}

internal fun markdownReport(data: ReportData): String = buildString {
    val info = data.info
    appendLine("# ELFTrace analysis report")
    appendLine()
    appendLine("Generated: ${data.generated} · ELFTrace ${data.version}")
    appendLine()
    appendLine("## Target")
    appendLine()
    appendLine("- File: `${data.fileName}`")
    appendLine("- Architecture: ${architecture(info)}")
    appendLine("- Entry: ${address(info?.entry ?: 0)}")
    appendLine("- Symbols: ${info?.syms?.size ?: 0}")
    appendLine("- Sections: ${info?.sections?.size ?: 0} · Segments: ${info?.segments?.size ?: 0}")
    info?.libraries?.takeIf { it.isNotEmpty() }?.let { appendLine("- Dependencies: ${it.joinToString(", ")}") }
    appendLine()
    data.radar?.let { radar ->
        appendLine("## Anti-analysis radar: ${radar.radar_score}/100")
        appendLine()
        if (radar.findings.isEmpty()) appendLine("No anti-analysis indicators found.")
        radar.findings.groupBy { it.category }.forEach { (category, findings) ->
            appendLine("### $category")
            appendLine()
            findings.forEach { f ->
                appendLine("- **${f.name}** (${f.severity}) at ${address(f.address)}")
                appendLine("  - ${f.description}")
                if (f.matched_value.isNotBlank()) appendLine("  - matched: `${f.matched_value.take(120)}`")
            }
            appendLine()
        }
        appendLine()
    }
    if (data.findings.isNotEmpty()) {
        appendLine("## Plugin findings: ${data.findings.size}")
        appendLine()
        data.findings.take(REPORT_FINDINGS).forEach { (plugin, f) ->
            appendLine("- [$plugin] **${f.rule_name}** (${f.severity}) at ${address(f.address)}")
            if (f.description.isNotBlank()) appendLine("  - ${f.description}")
        }
        if (data.findings.size > REPORT_FINDINGS) appendLine("- … ${data.findings.size - REPORT_FINDINGS} more")
        appendLine()
    }
    if (data.journal.isNotEmpty()) {
        appendLine("## Patch journal: ${data.journal.size}")
        appendLine()
        data.journal.forEach { row ->
            appendLine(
                "- ${address(row.address)} · ${row.kind} · before ${bytes(row.original, 64)} " +
                    "→ after ${bytes(row.patched, 64)}"
            )
        }
        appendLine()
    }
    appendLine("---")
    appendLine("Made with ELFTrace.")
}

private fun escape(text: String): String =
    text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")

private fun StringBuilder.row(vararg cells: String) {
    append("<tr>")
    cells.forEach { append("<td>").append(it).append("</td>") }
    appendLine("</tr>")
}

private fun code(text: String) = "<code>${escape(text)}</code>"

/** The same report as standalone HTML, readable without a Markdown viewer. */
internal fun htmlReport(data: ReportData): String = buildString {
    val info = data.info
    appendLine("<!doctype html><html><head><meta charset=\"utf-8\">")
    appendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    appendLine("<title>ELFTrace report</title>")
    appendLine("<style>body{font-family:system-ui,sans-serif;margin:16px;max-width:760px}")
    appendLine("h1{font-size:20px}h2{font-size:15px;margin-top:20px}")
    appendLine("code{font-family:monospace;font-size:12px;overflow-wrap:anywhere}")
    appendLine(".k{color:#666}")
    appendLine("table{border-collapse:collapse;width:100%}td{padding:3px 6px;border-bottom:1px solid #eee}</style>")
    appendLine("</head><body>")
    appendLine("<h1>ELFTrace analysis report</h1>")
    appendLine("<p class=\"k\">Generated: ${escape(data.generated)} · ELFTrace ${escape(data.version)}</p>")
    appendLine("<h2>Target</h2><table>")
    row("File", code(data.fileName))
    row("Architecture", escape(architecture(info)))
    row("Entry", code(address(info?.entry ?: 0)))
    row(
        "Symbols / sections / segments",
        "${info?.syms?.size ?: 0} / ${info?.sections?.size ?: 0} / ${info?.segments?.size ?: 0}"
    )
    appendLine("</table>")
    data.radar?.let { radar ->
        appendLine("<h2>Anti-analysis radar</h2>")
        appendLine("<p><b>${radar.radar_score}/100</b> · higher means more effort hiding itself.</p><table>")
        radar.findings.forEach { f ->
            row(escape(f.category), escape(f.name), code(address(f.address)), escape(f.severity))
        }
        appendLine("</table>")
    }
    if (data.findings.isNotEmpty()) {
        appendLine("<h2>Plugin findings · ${data.findings.size}</h2><table>")
        data.findings.take(REPORT_FINDINGS).forEach { (plugin, f) ->
            row(escape(plugin), escape(f.rule_name), code(address(f.address)), escape(f.severity))
        }
        appendLine("</table>")
    }
    if (data.journal.isNotEmpty()) {
        appendLine("<h2>Patch journal · ${data.journal.size}</h2><table>")
        data.journal.forEach { entry ->
            row(
                code(address(entry.address)),
                escape(entry.kind),
                code(bytes(entry.original, 40)),
                code(bytes(entry.patched, 40))
            )
        }
        appendLine("</table>")
    }
    appendLine("<hr><p class=\"k\">Made with ELFTrace.</p></body></html>")
}
