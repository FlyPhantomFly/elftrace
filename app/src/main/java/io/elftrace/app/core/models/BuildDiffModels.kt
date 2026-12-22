package io.elftrace.app.core.models

import com.google.gson.annotations.SerializedName

/**
 * Models for `diff_builds0`: two builds of one library compared by function.
 * The field names follow the Rust report, with `SerializedName` mapping the
 * snake_case wire names onto Kotlin camelCase.
 */

/** One side of the comparison: the parsed image and how much of it was named. */
data class BuildDiffSide(
    val path: String = "",
    val arch: String = "",
    @SerializedName("function_count") val functionCount: Int = 0,
    val named: Int = 0
)

/** One function on one side: what it is and what evidence was collected. */
data class DiffFunctionRef(
    /** The function's number in a Hermes bundle; a library has none. */
    val id: Int? = null,
    val address: String = "",
    val name: String = "",
    val size: Long = 0,
    val thumb: Boolean = false,
    val blocks: Int = 0,
    val strings: Int = 0,
    val calls: Int = 0
)

/** One instruction line in a side-by-side row. */
data class DiffDetailRef(
    val address: String = "",
    val text: String = ""
)

/** One aligned listing line: `same` has both sides, `old`/`new` only one. */
data class DiffDetailRow(
    val kind: String = "",
    val old: DiffDetailRef? = null,
    val new: DiffDetailRef? = null
)

/**
 * One function row: what matched and how. `status` is `unchanged`, `changed`,
 * `added` or `removed`; the string/call lists name the deltas, and `detail`
 * holds the bounded side-by-side listing.
 */
data class DiffFunction(
    val status: String = "",
    val name: String = "",
    @SerializedName("match_reason") val matchReason: String = "",
    val similarity: Double = 0.0,
    @SerializedName("block_similarity") val blockSimilarity: Double = 0.0,
    @SerializedName("string_similarity") val stringSimilarity: Double = 0.0,
    @SerializedName("call_similarity") val callSimilarity: Double = 0.0,
    val old: DiffFunctionRef? = null,
    val new: DiffFunctionRef? = null,
    @SerializedName("strings_added") val stringsAdded: List<String> = emptyList(),
    @SerializedName("strings_removed") val stringsRemoved: List<String> = emptyList(),
    @SerializedName("calls_added") val callsAdded: List<String> = emptyList(),
    @SerializedName("calls_removed") val callsRemoved: List<String> = emptyList(),
    @SerializedName("blocks_added") val blocksAdded: Int = 0,
    @SerializedName("blocks_removed") val blocksRemoved: Int = 0,
    @SerializedName("detail_truncated") val detailTruncated: Boolean = false,
    val detail: List<DiffDetailRow> = emptyList()
)

/** Strings only one of two bundles has: how many, and the first of them. */
data class DiffStringTable(
    val added: Int = 0,
    val removed: Int = 0,
    @SerializedName("added_values") val addedValues: List<String> = emptyList(),
    @SerializedName("removed_values") val removedValues: List<String> = emptyList()
)

/**
 * The whole report. `functions` is one page; `totalFunctions` counts rows after
 * the name filter, so paging stays meaningful.
 */
data class BuildDiffReport(
    val old: BuildDiffSide = BuildDiffSide(),
    val new: BuildDiffSide = BuildDiffSide(),
    val matched: Int = 0,
    val unchanged: Int = 0,
    val changed: Int = 0,
    val added: Int = 0,
    val removed: Int = 0,
    val offset: Int = 0,
    val returned: Int = 0,
    @SerializedName("total_functions") val totalFunctions: Int = 0,
    val truncated: Boolean = false,
    val functions: List<DiffFunction> = emptyList(),
    /** Hermes bundles only. */
    @SerializedName("string_table") val stringTable: DiffStringTable? = null,
    val error: String? = null
)
