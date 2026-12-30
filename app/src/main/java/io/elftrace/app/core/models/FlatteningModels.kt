package io.elftrace.app.core.models

/*
 * The replies of the control flow flattening analyses. Addresses are "0x.."
 * text, as the AI tools get them.
 */

/** The address of "0x1c4b0"; 0 when it is not one. */
fun cffAddress(text: String): Long = text.removePrefix("0x").toULongOrNull(16)?.toLong() ?: 0L

/** A function the scan took for flattened. */
data class CffHit(
    val name: String = "",
    val address: String = "",
    val size: Long = 0,
    val cases: Int = 0
)

data class CffScan(
    val scanned: Int = 0,
    val not_scanned: Int = 0,
    val not_confirmed: Int = 0,
    val flattened_count: Int = 0,
    val functions: List<CffHit> = emptyList()
)

/** Where one step goes. `kind` is one, two, several or unresolved. */
data class CffNode(
    val address: String = "",
    val kind: String = "",
    /** Addresses, "return" or "exit"; for `two`, when the condition holds, then when not. */
    val next: List<String> = emptyList(),
    val condition: String? = null,
    val why: String? = null
)

data class CffRecovery(
    val function: String = "",
    val address: String = "",
    val patchable: Boolean = false,
    val doubts: List<String> = emptyList(),
    val entry: CffNode = CffNode(),
    val cases: List<CffNode> = emptyList()
)

/** One change of the plan: `original` and `patched` are hex bytes. */
data class CffPatch(
    val address: String = "",
    val original: String = "",
    val patched: String = "",
    val before: List<String> = emptyList(),
    val after: List<String> = emptyList()
)

/** A way that keeps going through the dispatcher, and why. */
data class CffLeft(val case: String = "", val at: String? = null, val why: String = "")

data class CffPlan(
    val patches: List<CffPatch> = emptyList(),
    val left: List<CffLeft> = emptyList(),
    val paths_compared: Int = 0,
    val runs_compared: Int = 0
)

/** One function: what emulation recovered, and a plan or the reason for none. */
data class CffFunction(
    val recovery: CffRecovery = CffRecovery(),
    val plan: CffPlan? = null,
    val refused: String? = null
)
