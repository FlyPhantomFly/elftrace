package io.elftrace.app.core.models

import com.google.gson.annotations.SerializedName

/** What the engine wrote; see `code_export::Summary` in the engine. */
data class CodeExportSummary(
    /** Functions the choice covers. */
    val functions: Int = 0,
    val decompiled: Int = 0,
    /** Of those, how many the built-in decompiler wrote. */
    @SerializedName("in_house") val inHouse: Int = 0,
    val failed: Int = 0,
    val errors: List<CodeExportError> = emptyList(),
    val bytes: Long = 0,
    /** `timeout` or `size` when it ended early. */
    val stopped: String? = null
)

data class CodeExportError(val name: String = "", val address: String = "", val error: String = "")
