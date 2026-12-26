package io.elftrace.app.core

import com.google.gson.Gson
import com.google.gson.JsonObject

/** What to look for; [wire] is the engine's name for it. */
enum class SearchKind(val wire: String, val label: String, val hint: String) {
    Text("text", "Code", "A word in the decompiled code"),
    Instruction("instruction", "Instruction", "Part of an instruction, such as svc or mrs"),
    Constant("constant", "Number", "A number the code uses: 42, -1 or 0x2a"),
    Import("import", "Call", "Calls to an imported function, such as ptrace")
}

data class CodeSearchQuery(
    val kind: SearchKind = SearchKind.Instruction,
    val text: String = "",
    /** Also the functions discovery finds, for a stripped library. */
    val all: Boolean = false,
    /** Text: the built-in decompiler, much faster and rougher. */
    val quick: Boolean = true
)

/** One place the search found: in [function] (named [name]) at [address]. */
data class CodeHit(val function: Long, val name: String, val address: Long, val line: String)

/** One batch of functions searched; [next] is the function to go on from. */
data class CodeSearchBatch(
    val hits: List<CodeHit>,
    val more: Int,
    val next: Int,
    val total: Int,
    val done: Boolean
)

class CodeSearchException(message: String) : Exception(message)

/** The engine's half of a code search, so its state can be tested on the JVM. */
interface CodeSearchEngine {
    fun search(session: Long, query: CodeSearchQuery, from: Int, max: Int, token: Long): CodeSearchBatch
    fun close(session: Long)
    fun newToken(): Long
    fun cancel(token: Long)
}

object NativeCodeSearchEngine : CodeSearchEngine {
    private val gson = Gson()

    override fun search(session: Long, query: CodeSearchQuery, from: Int, max: Int, token: Long): CodeSearchBatch {
        val wire = JsonObject().apply {
            addProperty("kind", query.kind.wire)
            addProperty("text", query.text)
            addProperty("all", query.all)
            addProperty("in_house", query.quick)
        }.toString()
        val reply = gson.fromJson(JNIBridge.searchCode(session, wire, from, max, token), JsonObject::class.java)
            ?: throw CodeSearchException("the engine gave no answer")
        reply.get("error")?.let { throw CodeSearchException(it.asString) }
        val hits = reply.getAsJsonArray("hits").map {
            val hit = it.asJsonObject
            CodeHit(
                function = address(hit.get("function").asString),
                name = hit.get("name").asString,
                address = address(hit.get("address").asString),
                line = hit.get("line").asString
            )
        }
        return CodeSearchBatch(
            hits = hits,
            more = reply.get("more").asInt,
            next = reply.get("next").asInt,
            total = reply.get("total").asInt,
            done = reply.get("done").asBoolean
        )
    }

    override fun close(session: Long) {
        JNIBridge.exportClose(session)
    }

    override fun newToken(): Long = JNIBridge.createToken("search_code")

    override fun cancel(token: Long) {
        JNIBridge.cancelToken(token)
    }

    private fun address(text: String): Long = java.lang.Long.parseUnsignedLong(text.removePrefix("0x"), 16)
}
