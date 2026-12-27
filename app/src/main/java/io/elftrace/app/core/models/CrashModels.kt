package io.elftrace.app.core.models

/** A crash report read against the open library; see the engine's `crash::Report`. */
data class CrashReport(
    val library: CrashLibrary = CrashLibrary(),
    val process: String? = null,
    val signal: String? = null,
    val abort: String? = null,
    val frames: Int = 0,
    val matched: Int = 0,
    val different_build: Boolean = false,
    val stacks: List<CrashStack> = emptyList(),
    val error: String? = null
)

data class CrashLibrary(val name: String = "", val build_id: String? = null)

data class CrashStack(val frames: List<CrashFrame> = emptyList())

data class CrashFrame(
    val index: Int = 0,
    val pc: String = "",
    val library: String = "",
    val symbol: String? = null,
    val build_id: String? = null,
    /** `build_id` or `name` when the frame is in the open library. */
    val match: String? = null,
    val function: String? = null,
    val function_address: String? = null,
    val offset: Long? = null
) {
    val address: Long get() = parseHex(pc)
    val functionStart: Long? get() = function_address?.let(::parseHex)
    val inLibrary: Boolean get() = match != null

    /** The last part of the path, and the member of `base.apk!libfoo.so`. */
    val libraryName: String get() = library.substringAfterLast('!').substringAfterLast('/')

    private companion object {
        fun parseHex(text: String): Long = java.lang.Long.parseUnsignedLong(text.removePrefix("0x"), 16)
    }
}
