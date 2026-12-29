package io.elftrace.app.viewmodel

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class ToolGroup(val title: String) {
    Understand("Understand"),
    Name("Name functions"),
    Connect("Compare and connect")
}

/** The analyses offered on the Tools tab: [title] and what each one is for. */
enum class Tool(val group: ToolGroup, val title: String, val about: String) {
    Security(ToolGroup.Understand, "Security radar", "Packers, root, emulator and debugger checks, with a score"),
    CallGraph(ToolGroup.Understand, "Call graph", "Which function calls which"),
    StringHeat(ToolGroup.Understand, "String heatmap", "The functions that use the most text"),
    Clones(ToolGroup.Understand, "Clone functions", "Functions with the same code"),
    Deobfuscation(ToolGroup.Understand, "Deobfuscation", "Hidden strings, junk code and decryptors"),

    Recover(ToolGroup.Name, "Recover Functions", "Finds functions a stripped library does not list"),
    Libraries(ToolGroup.Name, "Library Functions", "Names functions of well-known libraries"),
    Il2Cpp(ToolGroup.Name, "Il2Cpp JSON", "Method names of a Unity game, from script.json"),
    Signatures(ToolGroup.Name, "Apply a signature file", "Names from a file made from another library"),

    CompareBuilds(ToolGroup.Connect, "Compare Builds", "What changed since an older version of this file"),
    NativeLinks(ToolGroup.Connect, "Native Links", "Java methods and the native code behind them"),
    CrashReport(ToolGroup.Connect, "Crash Report", "Shows the code a crash log points at")
}

/** The tools that can work on what is open, in the order they are shown. */
fun toolsFor(open: OpenKind, hasPackage: Boolean): List<Tool> = Tool.entries.filter { tool ->
    when (tool) {
        Tool.NativeLinks -> hasPackage
        Tool.CompareBuilds -> open != OpenKind.None
        else -> open == OpenKind.Elf
    }
}

/** Which tool is asked for, and what the ones without a state of their own last found. */
class ToolShelf {
    private val _sheet = MutableStateFlow<Tool?>(null)
    val sheet: StateFlow<Tool?> = _sheet.asStateFlow()
    private val _results = MutableStateFlow<Map<Tool, String>>(emptyMap())
    val results: StateFlow<Map<Tool, String>> = _results.asStateFlow()

    fun open(tool: Tool) {
        _sheet.value = tool
    }

    fun close() {
        _sheet.value = null
    }

    fun report(tool: Tool, result: String) = _results.update { it + (tool to result) }

    /** Another file is open. */
    fun clear() {
        _sheet.value = null
        _results.value = emptyMap()
    }
}
