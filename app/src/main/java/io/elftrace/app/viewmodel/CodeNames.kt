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
