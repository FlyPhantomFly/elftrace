package io.elftrace.app.core

import com.google.gson.Gson
import com.google.gson.JsonObject
import com.google.gson.annotations.SerializedName
import io.elftrace.app.core.models.DexClass
import io.elftrace.app.core.models.DexCode
import io.elftrace.app.core.models.DexReference
import io.elftrace.app.core.models.DexString
import io.elftrace.app.core.models.PackageSummary

/** A page of rows and how many there are in all; -1 when that is not counted. */
data class DexPage<T>(val rows: List<T>, val total: Int, val more: Boolean)

/** The engine refused a question; [message] is its reason. */
class PackageEngineException(message: String) : Exception(message)

/**
 * The questions the package screen asks. An interface so the screen's state can
 * be tested on the JVM, where the native library does not load.
 */
interface PackageEngine {
    fun summary(path: String): PackageSummary

    /** Unpacks the DEX files of one app; pass the result to [close]. */
    fun open(paths: List<String>, token: Long): Long
    fun close(session: Long)

    fun classes(session: Long, filter: String, offset: Int, token: Long): DexPage<DexClass>
    fun classDetail(session: Long, descriptor: String, token: Long): DexClass
    fun strings(session: Long, filter: String, offset: Int, token: Long): DexPage<DexString>
    fun code(
        session: Long, descriptor: String, method: String, signature: String, offset: Int, token: Long
    ): DexCode
    fun uses(session: Long, target: DexTarget, exact: Boolean, offset: Int, token: Long): DexPage<DexReference>

    fun newToken(): Long
    fun cancel(token: Long)
}

/** [PackageEngine] over the native library. */
object NativePackageEngine : PackageEngine {
    private const val PAGE = 200
    private const val CODE_PAGE = 1000
    private val gson = Gson()

    override fun summary(path: String): PackageSummary = parse(JNIBridge.apkInfo(path))

    override fun open(paths: List<String>, token: Long): Long =
        parse<Opened>(JNIBridge.dexOpen(paths, token)).session

    override fun close(session: Long) {
        JNIBridge.dexClose(session)
    }

    override fun classes(session: Long, filter: String, offset: Int, token: Long): DexPage<DexClass> {
        val answer: Classes = ask(session, token, "classes") {
            addProperty("filter", filter)
            page(offset, PAGE)
        }
        return DexPage(answer.classes, answer.total, answer.truncated)
    }

    override fun classDetail(session: Long, descriptor: String, token: Long): DexClass =
        ask<Classes>(session, token, "class") { addProperty("class", descriptor) }.classes.first()

    override fun strings(session: Long, filter: String, offset: Int, token: Long): DexPage<DexString> {
        val answer: Strings = ask(session, token, "strings") {
            addProperty("filter", filter)
            page(offset, PAGE)
        }
        return DexPage(answer.strings, answer.total, answer.truncated)
    }

    override fun code(
        session: Long, descriptor: String, method: String, signature: String, offset: Int, token: Long
    ): DexCode = ask(session, token, "code") {
        addProperty("class", descriptor)
        addProperty("method", method)
        addProperty("signature", signature)
        page(offset, CODE_PAGE)
    }

    override fun uses(
        session: Long, target: DexTarget, exact: Boolean, offset: Int, token: Long
    ): DexPage<DexReference> {
        val answer: Uses = ask(session, token, "uses") {
            addProperty("kind", target.kind.wire)
            addProperty("target", target.text)
            addProperty("exact", exact)
            page(offset, PAGE)
        }
        return DexPage(answer.references, -1, answer.truncated)
    }

    override fun newToken(): Long = JNIBridge.createToken("package")

    override fun cancel(token: Long) {
        JNIBridge.cancelToken(token)
    }

    private fun JsonObject.page(offset: Int, limit: Int) {
        addProperty("offset", offset)
        addProperty("limit", limit)
    }

    private inline fun <reified T> ask(
        session: Long, token: Long, op: String, fill: JsonObject.() -> Unit
    ): T {
        val query = JsonObject().apply {
            addProperty("op", op)
            fill()
        }
        return parse(JNIBridge.dexQuery(session, query.toString(), token))
    }

    /** The reply as [T]; an `{"error": …}`-only reply is the engine's refusal. */
    private inline fun <reified T> parse(json: String): T {
        val reply = gson.fromJson(json, JsonObject::class.java)
            ?: throw PackageEngineException("the engine gave no answer")
        val error = reply.get("error")
        if (reply.size() == 1 && error != null && !error.isJsonNull) {
            throw PackageEngineException(error.asString)
        }
        return gson.fromJson(reply, T::class.java)
    }
}

// Reply shapes. Every field is named, because R8 renames classes outside the
// models package.
private class Opened(@SerializedName("session") val session: Long = 0)

private class Classes(
    @SerializedName("classes") val classes: List<DexClass> = emptyList(),
    @SerializedName("total") val total: Int = 0,
    @SerializedName("truncated") val truncated: Boolean = false
)

private class Strings(
    @SerializedName("strings") val strings: List<DexString> = emptyList(),
    @SerializedName("total") val total: Int = 0,
    @SerializedName("truncated") val truncated: Boolean = false
)

private class Uses(
    @SerializedName("references") val references: List<DexReference> = emptyList(),
    @SerializedName("truncated") val truncated: Boolean = false
)
