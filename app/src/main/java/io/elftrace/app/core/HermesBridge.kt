package io.elftrace.app.core

import com.google.gson.Gson
import io.elftrace.app.core.models.BuildDiffReport
import io.elftrace.app.core.models.HermesDisassembly
import io.elftrace.app.core.models.HermesFunctionCalls
import io.elftrace.app.core.models.HermesFunctionPage
import io.elftrace.app.core.models.HermesHexPage
import io.elftrace.app.core.models.HermesJs
import io.elftrace.app.core.models.HermesPatchReport
import io.elftrace.app.core.models.HermesStringPage
import io.elftrace.app.core.models.HermesStringPreview
import io.elftrace.app.core.models.HermesStringXref
import io.elftrace.app.core.models.HermesSummary
import java.io.Closeable

/**
 * One Hermes bytecode session (`.hbc`, `index.android.bundle`).
 *
 * The native side keeps the bundle in memory and hands out a handle, the same
 * way [JNIBridge] does for an ELF. Decoding runs on the app's single native
 * dispatcher, so calls do not race; [close] is queued there too.
 */
class HermesBridge private constructor(
    private val nativeHandle: Long,
    val name: String
) : Closeable {

    private val gson = Gson()

    @Volatile
    private var isClosed = false

    private val handle: Long
        get() {
            check(!isClosed) { "HermesBridge($name) is closed" }
            return nativeHandle
        }

    companion object {
        private val gson = Gson()

        /**
         * Parse [bytes] as a Hermes bundle. A failure carries the native reason
         * ("HBC v101 is not supported", "truncated function table") so the UI can
         * say what is wrong with the file.
         */
        fun open(bytes: ByteArray, name: String): Result<HermesBridge> {
            val h = JNIBridge.hbcOpen(bytes, name)
            return opened(h, name)
        }

        /**
         * Open a bundle from its path. The native side maps the file and parses
         * from the mapping, so the bytes never enter the JVM heap or cross JNI
         * (the old path read the whole file into a `ByteArray` first).
         */
        fun openPath(path: String, name: String): Result<HermesBridge> {
            val h = JNIBridge.hbcOpenPath(path, name)
            return opened(h, name)
        }

        private fun opened(h: Long, name: String): Result<HermesBridge> {
            if (h != 0L) return Result.success(HermesBridge(h, name))
            val reason = try {
                JNIBridge.hbcLastError()
            } catch (_: Throwable) {
                ""
            }
            return Result.failure(
                IllegalStateException(
                    reason.ifBlank { "Not a Hermes bytecode bundle" }
                )
            )
        }
    }

    fun summary(): HermesSummary = parse(
        JNIBridge.hbcSummary(handle),
        HermesSummary(file = name, error = "Cannot read the bundle header")
    )

    fun functions(offset: Int = 0, limit: Int = 5000, filter: String = ""): HermesFunctionPage = parse(
        JNIBridge.hbcFunctions(handle, offset, limit, filter),
        HermesFunctionPage(error = "Cannot read the function table")
    )

    fun strings(offset: Int = 0, limit: Int = 5000, filter: String = ""): HermesStringPage = parse(
        JNIBridge.hbcStrings(handle, offset, limit, filter),
        HermesStringPage(error = "Cannot read the string table")
    )

    /** Functions whose bytecode loads [stringId]; empty when nothing does. */
    fun stringXrefs(stringId: Int): List<HermesStringXref> = try {
        gson.fromJson(
            JNIBridge.hbcStringXrefs(handle, stringId),
            Array<HermesStringXref>::class.java
        )?.toList() ?: emptyList()
    } catch (_: Exception) {
        emptyList()
    }

    /**
     * Functions that create [functionId] as a closure and the closures it
     * creates. A native failure comes back as [HermesFunctionCalls.error].
     */
    fun functionCalls(functionId: Int): HermesFunctionCalls = parse(
        JNIBridge.hbcFunctionCalls(handle, functionId),
        HermesFunctionCalls(id = functionId, error = "Cannot read this function's calls")
    )

    fun disassembly(functionId: Int): HermesDisassembly = parse(
        JNIBridge.hbcDisasm(handle, functionId),
        HermesDisassembly(id = functionId, error = "Cannot disassemble this function")
    )

    fun decompile(functionId: Int, token: Long = 0L): HermesJs = parse(
        JNIBridge.hbcDecompile(handle, functionId, token),
        HermesJs(id = functionId, error = "Cannot decompile this function")
    )

    /** Assemble [hasm] and write it into this function's body. */
    fun patchFunction(functionId: Int, hasm: String): HermesPatchReport = parse(
        JNIBridge.hbcPatchFunction(handle, functionId, hasm),
        HermesPatchReport(error = "Patch failed")
    )

    /** Replace one string-table entry, in place. */
    fun patchString(stringId: Int, text: String): HermesPatchReport = parse(
        JNIBridge.hbcPatchString(handle, stringId, text),
        HermesPatchReport(error = "String patch failed")
    )

    /** What [patchString] would change; the bundle stays as it is. */
    fun previewString(stringId: Int, text: String, token: Long): HermesStringPreview = parse(
        JNIBridge.hbcPreviewString(handle, stringId, text, token),
        HermesStringPreview(error = "Cannot check this text")
    )

    /** Compare with the older bundle at [otherPath]. */
    fun diffBuilds(otherPath: String, limit: Int, detailLimit: Int, token: Long): BuildDiffReport = parse(
        JNIBridge.hbcDiffBuilds(handle, otherPath, limit, detailLimit, token),
        BuildDiffReport(error = "Cannot compare these bundles")
    )

    /** Copies the bundle as it is now, edits included, for a code export. */
    fun exportOpen(): String = JNIBridge.hbcExportOpen(handle)

    /** A hex window into the bundle buffer, at most 4096 bytes. */
    fun hex(offset: Long, length: Long = 4096): HermesHexPage = parse(
        JNIBridge.hbcHex(handle, offset, length),
        HermesHexPage(error = "Cannot read the bundle buffer")
    )

    /** The current bundle buffer, patches included. */
    fun export(): ByteArray = JNIBridge.hbcBytes(handle)

    override fun close() {
        // Synchronised like JNIBridge.close: two closes racing past an
        // unguarded check would free the native bundle twice.
        synchronized(this) {
            if (isClosed) return
            isClosed = true
        }
        JNIBridge.hbcClose(nativeHandle)
    }

    private inline fun <reified T> parse(json: String, fallback: T): T =
        try {
            gson.fromJson(json, T::class.java) ?: fallback
        } catch (_: Exception) {
            fallback
        }
}
