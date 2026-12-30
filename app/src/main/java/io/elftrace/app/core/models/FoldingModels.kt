package io.elftrace.app.core.models

/*
 * The replies of the analyses that fold branches which always go one way.
 * Addresses are "0x.." text, as the AI tools get them.
 */

/** A function with such branches. */
data class BcfHit(
    val name: String = "",
    val address: String = "",
    val size: Long = 0,
    val branches: Int = 0
)

data class BcfScan(
    val scanned: Int = 0,
    val not_scanned: Int = 0,
    val foldable_count: Int = 0,
    val functions: List<BcfHit> = emptyList()
)

/** A global a condition reads, and what it holds. */
data class BcfGlobal(val address: String = "", val name: String? = null, val value: String = "")

/** A branch that goes the same way every time: `original` and `patched` are hex bytes. */
data class BcfBranch(
    val address: String = "",
    val instruction: String = "",
    val taken: Boolean = false,
    val target: String = "",
    val original: String = "",
    val patched: String = "",
    val reads: List<BcfGlobal> = emptyList()
)

/** A branch that was left, and why. */
data class BcfLeft(val address: String = "", val instruction: String = "", val why: String = "")

data class BcfFunction(
    val function: String = "",
    val address: String = "",
    val branches: List<BcfBranch> = emptyList(),
    val left: List<BcfLeft> = emptyList(),
    val runs_compared: Int = 0
)
