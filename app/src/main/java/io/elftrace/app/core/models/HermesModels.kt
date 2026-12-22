package io.elftrace.app.core.models

import com.google.gson.annotations.SerializedName

/** One Hermes bundle (`.hbc`, `index.android.bundle`) as the native side sees it. */
data class HermesSummary(
    val file: String = "",
    val version: Int = 0,
    @SerializedName("function_count") val functionCount: Int = 0,
    @SerializedName("string_count") val stringCount: Int = 0,
    @SerializedName("size_bytes") val sizeBytes: Long = 0,
    @SerializedName("opened_bytes") val openedBytes: Long = 0,
    val patches: Int = 0,
    @SerializedName("source_hash") val sourceHash: String = "",
    val error: String? = null
)

/** One bytecode function: the row the Files list shows and the Code tab opens. */
data class HermesFunction(
    val id: Int = 0,
    val name: String = "",
    @SerializedName("param_count") val paramCount: Int = 0,
    val registers: Int = 0,
    val offset: Long = 0,
    val size: Long = 0
)

data class HermesFunctionPage(
    val total: Int = 0,
    val items: List<HermesFunction> = emptyList(),
    val error: String? = null
)

/** One entry of the bundle's string table. */
data class HermesString(
    val id: Int = 0,
    val value: String = "",
    val utf16: Boolean = false,
    val identifier: Boolean = false
)

/** One instruction that uses a string, now and with the new text. */
data class HermesStringUse(
    @SerializedName("function_id") val functionId: Int = 0,
    val name: String = "",
    val offset: Long = 0,
    val before: String = "",
    val after: String = ""
)

/** What a string edit would change; nothing is written for it. */
data class HermesStringPreview(
    val from: String = "",
    val to: String = "",
    val identifier: Boolean = false,
    val uses: Int = 0,
    val functions: Int = 0,
    /** The first of the uses. */
    val places: List<HermesStringUse> = emptyList(),
    val notes: List<String> = emptyList(),
    val error: String? = null
)

data class HermesStringPage(
    val total: Int = 0,
    val items: List<HermesString> = emptyList(),
    val error: String? = null
)

/** One HASM instruction; `offset` is relative to the function body. */
data class HermesRow(
    val offset: Long = 0,
    val size: Int = 0,
    val mnemonic: String = "",
    val operands: String = ""
)

data class HermesDisassembly(
    val id: Int = 0,
    val name: String = "",
    @SerializedName("base_offset") val baseOffset: Long = 0,
    val hasm: String = "",
    val rows: List<HermesRow> = emptyList(),
    val error: String? = null
)

data class HermesJs(
    val id: Int = 0,
    /** JavaScript, or the function's HASM (headed by a comment) when the decompiler failed. */
    val js: String = "",
    val decompiled: Boolean = true,
    /** Why the decompiler failed, when [decompiled] is false. */
    val note: String? = null,
    val error: String? = null
)

/** One function that loads a string, at the instruction that loads it. */
data class HermesStringXref(
    @SerializedName("function_id") val functionId: Int = 0,
    val name: String = "",
    val offset: Long = 0,
    @SerializedName("function_offset") val functionOffset: Long = 0,
    val opcode: String = ""
)

/**
 * One end of a closure edge: a function that instantiates another as a closure,
 * or the function whose body that closure runs.
 */
data class HermesFunctionRef(
    @SerializedName("function_id") val functionId: Int = 0,
    val name: String = "",
    val offset: Long = 0,
    @SerializedName("function_offset") val functionOffset: Long = 0,
    val opcode: String = ""
)

/**
 * The functions that create [id] as a closure ([callers]) and the closures [id]
 * creates ([closures]), from the native static scan.
 */
data class HermesFunctionCalls(
    val id: Int = 0,
    val name: String = "",
    val callers: List<HermesFunctionRef> = emptyList(),
    val closures: List<HermesFunctionRef> = emptyList(),
    val error: String? = null
)

/** A hex window into the bundle buffer; [hex] is lowercase, two chars per byte. */
data class HermesHexPage(
    val offset: Long = 0,
    val length: Int = 0,
    val total: Long = 0,
    val hex: String = "",
    val error: String? = null
)

data class HermesPatchReport(
    val ok: Boolean = false,
    val patches: Int = 0,
    @SerializedName("size_bytes") val sizeBytes: Long = 0,
    @SerializedName("opened_bytes") val openedBytes: Long = 0,
    val error: String? = null
)
