package io.elftrace.app.core.models

import com.google.gson.annotations.SerializedName

/** One Hermes bundle inside the package, with its HBC header counts. */
data class PackageHermes(
    val name: String = "",
    val size: Long = 0,
    val summary: PackageHermesSummary? = null,
    val error: String? = null
)

data class PackageHermesSummary(
    val version: Long = 0,
    val functions: Long = 0,
    val strings: Long = 0,
    val unrecognized_functions: Long = 0,
    val roundtrip_identical: Boolean = false,
    val differing_bytes: Long? = null,
    val emit_error: String? = null
)

/** One function decompiled out of a Hermes bundle; `error` replaces `source`. */
data class PackageHermesFunction(
    val index: Long = 0,
    val name: String = "",
    val source: String? = null,
    val error: String? = null
)

/**
 * One page of [PackageHermesFunction] plus how much of the bundle is reachable:
 * only [trustworthy] of [totalFunctions] have a header the parser can read, and
 * [matched] functions match the current name filter.
 */
data class PackageHermesPage(
    val functions: List<PackageHermesFunction> = emptyList(),
    val matched: Int = 0,
    val offset: Int = 0,
    @com.google.gson.annotations.SerializedName("next_offset") val nextOffset: Int? = null,
    val trustworthy: Long = 0,
    @com.google.gson.annotations.SerializedName("total_functions") val totalFunctions: Long = 0
)

/** One method that answers a cross-reference query. */
data class PackageXrefHit(
    val `class`: String = "",
    val method: String = "",
    val proto: String = "",
    val calls: Int? = null
)

/** One DEX cross-reference query over a package's whole bytecode. */
data class PackageXref(
    val target: String = "",
    val kind: String = "",
    val mode: String = "",
    val dex_files: Int = 0,
    val methods_indexed: Int = 0,
    val skipped: List<String> = emptyList(),
    val matched: Int = 0,
    val matched_keys: List<String> = emptyList(),
    val total: Int = 0,
    val returned: Int = 0,
    val truncated: Boolean = false,
    val note: String? = null,
    val hits: List<PackageXrefHit> = emptyList()
)

/**
 * One row of the Native Links sheet: a Java `native` method on the left, the
 * library and address that implement it on the right. `kind` is `export`,
 * `register_natives` or `unresolved`; an unresolved row has no library and
 * address 0, so it is listed but cannot be jumped to.
 */
data class NativeLinkRow(
    @SerializedName("class_name") val className: String = "",
    @SerializedName("method_name") val methodName: String = "",
    val signature: String = "",
    val abi: String = "",
    val library: String = "",
    val address: Long = 0,
    val kind: String = "",
    val symbol: String = ""
) {
    val implemented: Boolean get() = address != 0L && library.isNotEmpty()
    val key: String get() = "$className#$methodName$signature@$library:$address:$kind"
}

/** What `apkNativeLinks0` returns: the counts, the ABIs and the flat rows. */
data class NativeLinksReport(
    @SerializedName("dex_files") val dexFiles: Int = 0,
    val declared: Int = 0,
    val resolved: Int = 0,
    val unresolved: Int = 0,
    val abis: List<String> = emptyList(),
    val links: List<NativeLinkRow> = emptyList(),
    val errors: List<String> = emptyList(),
    val error: String? = null
)

/** One `<intent-filter>`; the engine writes each accepted link or type as text. */
data class PackageIntentFilter(
    val actions: List<String> = emptyList(),
    val categories: List<String> = emptyList(),
    val data: List<String> = emptyList()
)

/** One declared component and who can reach it. */
data class PackageComponent(
    /** `activity`, `activity-alias`, `service`, `receiver` or `provider`. */
    val kind: String = "",
    val name: String = "",
    /** What Android treats it as, also when the manifest does not say. */
    @SerializedName("effective_exported") val exported: Boolean = false,
    val permission: String? = null,
    @SerializedName("read_permission") val readPermission: String? = null,
    @SerializedName("write_permission") val writePermission: String? = null,
    val process: String? = null,
    val authorities: List<String> = emptyList(),
    @SerializedName("intent_filters") val intentFilters: List<PackageIntentFilter> = emptyList(),
    @SerializedName("deep_links") val deepLinks: List<String> = emptyList(),
    val launcher: Boolean = false,
    /** Reasons for a second look, never a proven weakness. */
    val concerns: List<String> = emptyList()
)

/** One named resource; [text] is its default value as text to read. */
data class PackageResource(
    val id: String = "",
    val type: String? = null,
    val name: String? = null,
    val text: String? = null
)
