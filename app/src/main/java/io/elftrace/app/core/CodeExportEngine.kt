package io.elftrace.app.core

import com.google.gson.Gson
import com.google.gson.JsonObject
import io.elftrace.app.core.models.CodeExportSummary

/** Which functions an export covers; [wire] is the engine's name for it. */
enum class ExportScope(val wire: String) { Function("callees"), Callees("callees"), Named("named"), All("all") }

enum class ExportFormat(val wire: String, val extension: String) { C("c", "c"), Json("json", "json") }

data class ExportOptions(
    val scope: ExportScope = ExportScope.Function,
    val format: ExportFormat = ExportFormat.C,
    val address: Long = 0,
    val depth: Int = 1,
    /** Only the built-in decompiler: much faster, rougher. */
    val quick: Boolean = false,
    val title: String = "",
    /** The open file is a Hermes bundle: [address] is a function's number and the listing is JavaScript. */
    val bundle: Boolean = false,
    /** Bundles: also write a source map for stack traces. */
    val sourceMap: Boolean = false
) {
    val extension: String get() = if (bundle && format == ExportFormat.C) "js" else format.extension
    val writesMap: Boolean get() = bundle && sourceMap && format == ExportFormat.C
}

data class ExportProgress(val done: Int = 0, val total: Int = 0, val function: String = "")

class CodeExportException(message: String) : Exception(message)

/** The engine's half of an export, so its state can be tested on the JVM. */
interface CodeExportEngine {
    fun count(session: Long, options: ExportOptions, token: Long): Int
    fun run(session: Long, options: ExportOptions, output: String, token: Long): CodeExportSummary
    fun progress(token: Long): ExportProgress?
    fun close(session: Long)
    fun newToken(): Long
    fun cancel(token: Long)
}

object NativeCodeExportEngine : CodeExportEngine {
    private val gson = Gson()

    override fun count(session: Long, options: ExportOptions, token: Long): Int =
        checked(JNIBridge.exportCount(session, wire(options), token)).get("functions").asInt

    override fun run(session: Long, options: ExportOptions, output: String, token: Long): CodeExportSummary =
        gson.fromJson(
            checked(JNIBridge.exportRun(session, wire(options), output, token)),
            CodeExportSummary::class.java
        )

    override fun progress(token: Long): ExportProgress? {
        val reply = gson.fromJson(JNIBridge.tokenProgress(token), JsonObject::class.java)
        if (reply == null || !reply.has("done")) return null
        return ExportProgress(reply.get("done").asInt, reply.get("total").asInt, reply.get("message").asString)
    }

    override fun close(session: Long) {
        JNIBridge.exportClose(session)
    }

    override fun newToken(): Long = JNIBridge.createToken("export")

    override fun cancel(token: Long) {
        JNIBridge.cancelToken(token)
    }

    /** The session number in the reply of `JNIBridge.exportOpen`. */
    fun session(reply: String): Long = checked(reply).get("session").asLong

    private fun wire(options: ExportOptions): String = JsonObject().apply {
        addProperty("scope", options.scope.wire)
        addProperty("format", options.format.wire)
        addProperty("address", options.address)
        addProperty("depth", if (options.scope == ExportScope.Function) 0 else options.depth)
        addProperty("in_house", options.quick)
        addProperty("title", options.title)
        addProperty("source_map", options.writesMap)
    }.toString()

    private fun checked(json: String): JsonObject {
        val reply = gson.fromJson(json, JsonObject::class.java)
            ?: throw CodeExportException("the engine gave no answer")
        reply.get("error")?.let { throw CodeExportException(it.asString) }
        return reply
    }
}
