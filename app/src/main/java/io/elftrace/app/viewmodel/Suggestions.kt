package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.ElfInfo

/** Where a suggestion leads. */
sealed interface SuggestionTarget {
    data class OpenTool(val tool: Tool) : SuggestionTarget

    /** A filter of the function list. */
    data class Filter(val key: String) : SuggestionTarget
    data class AnalysisTab(val tab: Int) : SuggestionTarget
}

data class Suggestion(val text: String, val target: SuggestionTarget)

private const val MOST = 3

/** A library with fewer named functions than this lists next to nothing. */
private const val FEW_FUNCTIONS = 30

/** Up to three things worth doing next, from what the open library shows about itself. */
fun suggestionsFor(info: ElfInfo, fileName: String, hasPackage: Boolean): List<Suggestion> {
    val name = fileName.lowercase()
    val natives = info.syms.count { it.isJni && it.value != 0L }
    val named = info.syms.count { it.value != 0L && info.isExecutable(it.value) }
    return listOfNotNull(
        Suggestion(
            "This is a Unity game. Load its script.json for the method names",
            SuggestionTarget.OpenTool(Tool.Il2Cpp)
        ).takeIf { name.startsWith("libil2cpp") },
        Suggestion(
            "This is a Flutter app's code. Its strings are the best way in",
            SuggestionTarget.AnalysisTab(ANALYSIS_TAB_STRINGS)
        ).takeIf { name.startsWith("libapp.so") },
        Suggestion(
            if (natives == 1) "1 native method called from Java" else "$natives native methods called from Java",
            SuggestionTarget.Filter("jni")
        ).takeIf { natives > 0 },
        Suggestion("Few functions are listed. Find the rest", SuggestionTarget.OpenTool(Tool.Recover))
            .takeIf { named < FEW_FUNCTIONS },
        Suggestion("See which Java methods lead here", SuggestionTarget.OpenTool(Tool.NativeLinks))
            .takeIf { hasPackage },
        Suggestion("Check it for packers and debugger checks", SuggestionTarget.OpenTool(Tool.Security))
    ).take(MOST)
}
