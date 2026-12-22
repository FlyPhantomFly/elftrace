package io.elftrace.app.core.models

import com.google.gson.Gson

/**
 * What the in-app MCP server is doing, from `JNIBridge.mcpStatus()`'s
 * `activity` object (the same data as the `server_status` tool).
 */
data class McpActivity(
    val running: List<McpRunningCall> = emptyList(),
    val open_files: List<McpOpenFile> = emptyList()
) {
    companion object {
        private val gson = Gson()

        /** The `activity` of a status reply; empty when the server is off. */
        fun fromStatus(json: String): McpActivity = try {
            gson.fromJson(json, McpStatusReply::class.java)?.activity ?: McpActivity()
        } catch (_: Exception) {
            McpActivity()
        }
    }
}

/** One tool call in progress. `total` 0 means the tool does not count its work. */
data class McpRunningCall(
    val id: String = "",
    val tool: String = "",
    val seconds: Long = 0,
    val done: Long = 0,
    val total: Long = 0,
    /** Calls ahead of it at the one Ghidra decompiler; null when it is not in that queue. */
    val queue_position: Int? = null
) {
    /** "decompile · 12s", "decompile · 3s · 2 ahead" or "hbc_string_xrefs · 4s · 41%". */
    fun label(): String {
        val percent = if (total > 0) " · ${(done * 100 / total).coerceIn(0, 100)}%" else ""
        val waiting = queue_position?.takeIf { it > 0 }?.let { " · $it ahead" }.orEmpty()
        return "$tool · ${seconds}s$percent$waiting"
    }
}

/** A file an MCP session holds; `busy_with` names the tool using it now. */
data class McpOpenFile(
    val path: String = "",
    val kind: String = "",
    val busy_with: String? = null,
    val busy_seconds: Long? = null
) {
    val name: String get() = path.substringAfterLast('/')
}

private data class McpStatusReply(
    val running: Boolean = false,
    val activity: McpActivity? = null
)
