package io.elftrace.app.core.models

/** What the signature libraries know about the open file; `signatures::IdentifyReport` in the engine. */
data class IdentifyReport(
    /** Functions without a name that were looked at. */
    val considered: Int = 0,
    val matches: List<IdentifyMatch> = emptyList(),
    val error: String? = null
)

data class IdentifyMatch(
    val address: Long = 0,
    /** The symbol, and the same for reading. */
    val to: String = "",
    val shown: String = "",
    /** `body`, `calls` or `prefix`. */
    val by: String = "",
    val library: String = ""
)
