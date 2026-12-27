package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.ElfInfo

/** A function named in the code on screen. */
data class CodeName(val address: Long, val name: String)

/**
 * The functions of the open library by the names decompiled code gives them:
 * the symbol, or `sub_` and the address for one without.
 */
class CodeNames private constructor(private val info: ElfInfo, private val addresses: Map<String, Long>) {
    fun find(word: String): CodeName? {
        val address = addresses[word]
            ?: UNNAMED.matchEntire(word)?.groupValues?.get(1)?.toLong(16)?.takeIf { it != 0L && info.isExecutable(it) }
            ?: return null
        return CodeName(address, word)
    }

    companion object {
        /** `sub_` and at least eight digits, as the engine writes it. */
        private val UNNAMED = Regex("sub_([0-9A-Fa-f]{8,15})")

        /** Walks every symbol, so not on the main thread. */
        fun of(info: ElfInfo): CodeNames {
            val stubs = info.sections.filter { it.name.startsWith(".plt") }
                .map { it.vaddr until it.vaddr + it.size }
            val named = info.syms.filter { it.value != 0L && it.sym.isNotEmpty() && info.isExecutable(it.value) }
            // An exported function shares its name with the stub the library calls
            // it through, and with a Thumb one in the code. The last entry wins:
            // the function, which comes before what the linker added.
            val (stub, function) = named.partition { sym -> stubs.any { sym.value in it } }
            return CodeNames(info, (stub + function.asReversed()).associate { it.sym to it.value })
        }
    }
}

/** A parameter or local in the code on screen: [original] is the decompiler's name. */
data class CodeVariable(val function: Long, val original: String, val name: String, val type: String)

/**
 * The variables of the function on screen: the names the decompilers make up
 * (`param_1`, `iVar2`, `local_28`, `a0`) and the ones the user gave them, each
 * back to the decompiler's name the engine keys it by.
 */
class CodeVariables(private val function: Long, saved: List<io.elftrace.app.core.db.VariableRecord>) {
    private val byName = saved.filter { it.function == function }.associateBy { it.name }
    private val byOriginal = saved.filter { it.function == function }.associateBy { it.variable }

    fun find(word: String): CodeVariable? {
        byName[word]?.let { return CodeVariable(function, it.variable, it.name, it.type) }
        // A generated name the user renamed is no longer in the listing.
        if (byOriginal.containsKey(word) || !GENERATED.matches(word)) return null
        return CodeVariable(function, word, word, "")
    }

    companion object {
        /** Ghidra's and the in-house engine's names for values without one. */
        private val GENERATED = Regex(
            "param_\\d+|local_[0-9a-fA-F_]+|[a-z]{1,4}Var\\d+|[a-z]{1,4}Stack_[0-9a-fA-F_]+|" +
                "(?:in|unaff|extraout|in_stack)_\\w+|a\\d{1,2}|v\\d{1,3}"
        )
    }
}
