package io.elftrace.app.core.models

import com.google.gson.annotations.SerializedName

data class ElfSegmentDTO(
    val p_type: String = "",
    val flags: String = "",
    val vaddr: Long = 0,
    val offset: Long = 0,
    val filesz: Long = 0,
    val memsz: Long = 0
)

data class ElfSectionDTO(
    val name: String = "",
    val sh_type: String = "",
    val flags: String = "",
    val vaddr: Long = 0,
    val offset: Long = 0,
    val size: Long = 0
)

/** Instruction set of the open image, used for emulation register labels. */
enum class EmuArch(
    val returnRegister: String,
    val maxArgs: Int,
    val argumentHint: String,
    /** Register the Trace dialog starts from on this ABI. */
    val traceRegister: String
) {
    AARCH64("x0", 8, "Comma-separated x0..x7 values, decimal or 0x hex", "x0"),
    ARM32("r0", 4, "Comma-separated r0..r3 values (Thumb is detected from the symbol table)", "r0"),
    X86_64("rax", 8, "Comma-separated: rdi, rsi, rdx, rcx, r8, r9, then stack slots", "rdi"),
    I386("eax", 8, "Comma-separated stack arguments, first argument first (cdecl)", "eax"),
    UNKNOWN("x0", 8, "Comma-separated argument values, decimal or 0x hex", "x0");

    companion object {
        fun of(eMachine: Int): EmuArch = when (eMachine) {
            183 -> AARCH64
            40 -> ARM32
            62 -> X86_64
            3 -> I386
            else -> UNKNOWN
        }
    }
}

data class ElfInfo(
    val e_machine: Int = 0,
    val entry: Long = 0,
    val is_64: Boolean = true,
    val soname: String = "",
    val interpreter: String? = null,
    val libraries: List<String> = emptyList(),
    val syms: List<SymsDTO> = emptyList(),
    val segments: List<ElfSegmentDTO> = emptyList(),
    val sections: List<ElfSectionDTO> = emptyList()
) {
    val emuArch: EmuArch
        get() = EmuArch.of(e_machine)

    /** Address inside a section the loader may execute (flags carry `X`). When
     *  the image carries no executable section flags to judge by, treat every
     *  address as a candidate rather than emptying the list. */
    fun isExecutable(address: Long): Boolean {
        var sawExecutable = false
        for (section in sections) {
            if (!section.flags.contains('X')) continue
            sawExecutable = true
            if (address >= section.vaddr && address < section.vaddr + section.size) return true
        }
        return !sawExecutable
    }

    /** Start of the function [address] lies in, or [address] itself outside every
     *  known one. The engine's `find_function_range` goes by the same rule. */
    fun functionStart(address: Long): Long {
        val at = if (emuArch == EmuArch.ARM32) address and 1L.inv() else address
        var start = Long.MAX_VALUE
        for (sym in syms) {
            if (sym.value == 0L || sym.sym.startsWith("$")) continue
            if (sym.value == at) return at
            if (sym.value < at && at - sym.value < sym.size) start = minOf(start, sym.value)
        }
        return if (start == Long.MAX_VALUE) address else start
    }

    /** Argument-less constructor of the class that owns [address], or null.
     *  Mirrors the emulator's own lookup: a C++ method shares its class prefix
     *  with `<class>C1Ev` / `<class>C2Ev`, and the name has to continue there
     *  as a member would — a name-length digit or a constructor/destructor
     *  `C`/`D` — not run on into some unrelated word. */
    fun constructorFor(address: Long): SymsDTO? {
        val thumbBit = emuArch == EmuArch.ARM32
        val target = syms.firstOrNull {
            it.value == address || (thumbBit && it.value == (address or 1L))
        }?.sym ?: return null
        if (!target.startsWith("_ZN")) return null
        var best: SymsDTO? = null
        for (sym in syms) {
            val prefix = sym.sym.removeSuffix("C2Ev").takeIf { it != sym.sym }
                ?: sym.sym.removeSuffix("C1Ev").takeIf { it != sym.sym }
                ?: continue
            if (!target.startsWith(prefix) || target.length <= prefix.length) continue
            val next = target[prefix.length]
            if (next.isDigit() || next == 'C' || next == 'D') {
                val at = if (thumbBit) sym.value and 1L.inv() else sym.value
                if (at != 0L && at != address) {
                    if (best?.sym?.endsWith("C1Ev") != true) best = sym
                }
            }
        }
        return best?.let {
            if (thumbBit) it.copy(value = it.value and 1L.inv()) else it
        }
    }
}

/** [query] as the digits of an address prefix: what is left of `0x7F1` after
 *  the `0x`, or null when the text holds a letter past `f`, whose needle can
 *  never occur in a hex address. Callers use the null to skip formatting one
 *  address per row while the user types a name. */
fun hexQueryOf(query: String): String? {
    val clean = query.trim().removePrefix("0x").removePrefix("0X")
    if (clean.isEmpty()) return null
    for (c in clean) {
        if (!(c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F')) return null
    }
    return clean
}

/** [value] as upper-case hex padded to 8 digits, in ASCII digits.
 *  `String.format("%08X", …)` follows the device locale and prints a locale's
 *  own digits (Arabic-Indic on an `ar` device), which never matches a typed
 *  address. */
fun addressHex(value: Long): String =
    java.lang.Long.toHexString(value).uppercase().padStart(8, '0')

data class SymsDTO(
    val sym: String = "",
    val value: Long = 0,
    val size: Long = 0,
    val thumb: Boolean = false,
    val demangled: String? = null,
    val jni_class: String? = null,
    val jni_method: String? = null
) {
    /** `Class -> method` for a `Java_*` export; a registration row has no class. */
    val displayName: String
        get() = demangled
            ?: jni_method?.let { method -> jni_class?.let { "$it -> $method" } ?: method }
            ?: sym

    val isJni: Boolean
        get() = jni_method != null || sym.startsWith("Java_") || sym.contains("JNI_OnLoad")
}

/** A `JNINativeMethod` row from `JNI_OnLoad`: what it registers and where. */
data class RegisterNative(
    val name: String = "",
    val signature: String = "",
    val address: Long = 0
) {
    /** The name with its signature, e.g. `probe()V`: all the table records. */
    val label: String
        get() = name + signature
}

data class RegisterNativeList(val data: List<RegisterNative> = emptyList())

/** Result of a stripped-binary function discovery pass. */
data class StringXref(
    @SerializedName("str") val strAddr: Long,
    @SerializedName("code") val codeAddr: Long
)

data class DiscoveryResult(
    val added: Int = 0,
    val known: Int = 0,
    @SerializedName("scanned_bytes") val scannedBytes: Long = 0,
    val truncated: Boolean = false,
    @SerializedName("string_refs") val stringRefs: List<StringXref> = emptyList(),
    val error: String? = null
)

data class PatchResult(
    val address: Long = 0,
    val original_bytes: List<Int> = emptyList(),
    val patched_bytes: List<Int> = emptyList(),
    val patch_type: String = "",
    val success: Boolean = false,
    val error: String? = null
)

/** What an assembled patch would write. [text] and [replaces] are listing lines. */
data class PatchPlan(
    val address: Long = 0,
    val bytes: List<Int> = emptyList(),
    val text: List<String> = emptyList(),
    val replaces: List<String> = emptyList(),
    /** Bytes of `nop` at the end, up to the end of the last instruction covered. */
    val padding: Int = 0
)

data class PatchPreview(val plan: PatchPlan? = null, val error: String? = null)

/** A change that suits one instruction: [kind] is the engine's name for it. */
data class PatchIdea(val kind: String = "", val instruction: String = "")

data class PropagatedPatch(
    val address: Long = 0,
    val status: String = "",
    val reason: String? = null,
    val original_bytes: List<Int> = emptyList(),
    val patched_bytes: List<Int> = emptyList()
)

data class PatchPropagationReport(
    val seed_address: Long = 0,
    val mode: String = "",
    val dry_run: Boolean = false,
    val total_candidates: Int = 0,
    val applied: Int = 0,
    val skipped: Int = 0,
    val truncated: Boolean = false,
    val entries: List<PropagatedPatch> = emptyList(),
    val error: String? = null
)

/** Where a byte search hit, lowest address first. */
data class ByteMatches(
    val matches: List<Long> = emptyList(),
    val truncated: Boolean = false,
    val error: String? = null
)

data class SecurityFinding(
    val category: String = "",
    val name: String = "",
    val address: Long = 0,
    val offset: Long = 0,
    val matched_value: String = "",
    val severity: String = "",
    val description: String = ""
)

data class SecurityScan(
    val findings: List<SecurityFinding> = emptyList(),
    /** 0 to 100: how much effort the library spends on hiding itself. */
    val radar_score: Int = 0
)

data class SectionEntropy(
    val name: String = "",
    val address: Long = 0,
    val size: Long = 0,
    /** Bits per byte, 0 to 8. */
    val entropy: Double = 0.0,
    val is_executable: Boolean = false,
    val is_high_entropy: Boolean = false
)

data class EntropyReport(
    val overall_entropy: Double = 0.0,
    val is_likely_packed: Boolean = false,
    val sections: List<SectionEntropy> = emptyList()
)

/** What [io.elftrace.app.core.JNIBridge.security] found in the open library. */
data class SecurityReport(
    val scan: SecurityScan = SecurityScan(),
    val entropy: EntropyReport = EntropyReport(),
    val error: String? = null
)

data class CodeIns(
    val data: List<Instruction> = emptyList()
)

data class Instruction(
    val address: Long = 0,
    val bytes: List<Int> = emptyList(),
    val mnemonic: String = "",
    val op_str: String = "",
    val comment: String? = null,
    /** Immediate branch/call target, when the instruction has one. */
    val target: Long? = null,
    /** IDA-style operand text with resolved symbol names; [op_str] stays numeric. */
    val display_op_str: String? = null,
    /** `.text` / `.plt` / `.rodata` of the address, when sections exist. */
    val section: String? = null
) {
    val bytesHex: String
        get() = bytes.joinToString(" ") { "%02X".format(it and 0xFF) }
}

data class SData(
    val data: List<StringItem> = emptyList()
)

/** One function banner in the whole-image listing. */
data class ListingHeader(
    val address: Long = 0,
    val name: String = "",
    val thumb: Boolean = false
)

/** One non-code data line of the IDA view. */
data class ListingData(
    val address: Long = 0,
    val kind: String = "",
    val value: String = ""
)

/** One page of the whole-image listing: code and data lines from an address on. */
data class FullListing(
    val instructions: List<Instruction> = emptyList(),
    val truncated: Boolean = false,
    /** Where the next page starts; null on the last one. */
    val next: Long? = null,
    /** Functions in the whole image, not only on this page. */
    val functions: Int = 0,
    val headers: List<ListingHeader> = emptyList(),
    val data: List<ListingData> = emptyList()
)

data class StringItem(
    val paddr: Long = 0,
    val vaddr: Long = 0,
    val size: Int = 0,
    val string: String = ""
)

data class XRefItem(
    val from_address: Long = 0,
    val to_address: Long = 0,
    val kind: String = "",
    val instruction: String = "",
    val caller_func: String? = null
)

data class XRefResponse(
    val target_address: Long = 0,
    val refs: List<XRefItem> = emptyList()
)

data class CalleeItem(
    val target_address: Long = 0,
    val target_name: String = "",
    val instruction: String = "",
    val call_count: Int = 0
)

data class CallHierarchy(
    val function_address: Long = 0,
    val function_name: String = "",
    val callers: List<XRefItem> = emptyList(),
    val callees: List<CalleeItem> = emptyList()
)

data class TraceStep(
    val address: Long = 0,
    val role: String = "",
    val instruction: String = "",
    val note: String = ""
)

data class TraceValueReport(
    val function_address: Long = 0,
    val function_name: String = "",
    val target: String = "",
    val origin: String = "",
    val registers: List<String> = emptyList(),
    val steps: List<TraceStep> = emptyList(),
    val error: String? = null
)

data class PluginPatch(
    val mode: String = "",
    val value: String = "",
    val offset: Long = 0
)

data class PluginRule(
    val name: String = "",
    val type: String = "",
    val pattern: String = "",
    val severity: String = "INFO",
    val description: String = "",
    @SerializedName("case_sensitive")
    val caseSensitive: Boolean = false,
    @SerializedName("match_mode")
    val matchMode: String = "contains",
    val patch: PluginPatch? = null
)

data class PluginManifest(
    val id: String = "",
    val name: String = "",
    val version: String = "1.0",
    val author: String = "",
    val description: String = "",
    val arch: List<String> = emptyList(),
    val rules: List<PluginRule> = emptyList(),
    val script: String? = null,
    /** Whether this plugin is enabled by default when first loaded.
     *  Noisy INFO-only built-ins set this false so "Run All" stays quiet. */
    @SerializedName("default_enabled")
    val defaultEnabled: Boolean = true
)

data class PluginFinding(
    val rule_name: String = "",
    val rule_type: String = "",
    val address: Long = 0,
    val offset: Long = 0,
    val matched_value: String = "",
    val severity: String = "INFO",
    val description: String = "",
    val symbol_name: String? = null,
    val patch: PluginPatch? = null
)

data class PluginReport(
    val plugin_id: String = "",
    val plugin_name: String = "",
    val total_findings: Int = 0,
    val findings: List<PluginFinding> = emptyList(),
    val error: String? = null,
    /** True when one or more rules hit the per-rule cap (or the Rhai 256-cap)
     *  and results were silently dropped. UI shows "showing first N". */
    val truncated: Boolean = false
)

data class LoadedPlugin(
    val manifest: PluginManifest,
    val rawJson: String,
    val enabled: Boolean = true,
    val isBuiltIn: Boolean = false,
    val lastReport: PluginReport? = null
)

data class EmuImportCall(
    val name: String = "",
    val calls: Long = 0
)

/** One intercepted import call, present when the run asked to log stub calls. */
data class EmuStubCall(
    val name: String = "",
    val args: List<Long> = emptyList(),
    /** Null when the call ended the run. */
    val return_value: Long? = null,
    /** `override`, `serviced`, `unserviced` or `aborted`. */
    val handled: String = "",
    /** Text of the heap C string a string override returned, when one was used. */
    val return_string: String? = null
)

data class EmuWrite(
    val address: Long = 0,
    val size: Long = 0
)

data class EmuJniCall(
    val name: String = "",
    val calls: Long = 0
)

/** The JNI table handed to a JNI_OnLoad/Java_* native, and what it answered. */
data class EmuJniDispatch(
    /** `vm` for JNI_OnLoad/JNI_OnUnload, `env` for a Java_* native. */
    val table: String = "",
    /** This process runs on a live JVM (the app), not the emulator's stub table. */
    val live_vm: Boolean = false,
    val served: List<EmuJniCall> = emptyList(),
    /** The first function the host could not serve, with the reason. */
    val refused: String? = null
)

/** Where a faulting run touched memory it was not allowed to. */
data class EmuFault(
    val access: String = "",
    val address: Long = 0
)

/** One control-flow target an emulated run reached.
 *
 *  [kind] is `block` for a basic-block start and `call` for a call into an
 *  import stub; [address] is image-relative and jumpable in both cases.
 *  [count] is how many times the target was hit again, so a loop stays a few
 *  rows instead of one row per pass. */
data class EmuTraceStep(
    val address: Long = 0,
    val symbol: String? = null,
    val kind: String = "",
    val count: Long = 1
)

/**
 * One range of memory a run left different. [address] is image-relative (and
 * jumpable) in the `image` region and a guest address elsewhere; [before] and
 * [after] hold at most the first 64 bytes of [size].
 */
data class EmuMemoryChange(
    val region: String = "",
    val address: Long = 0,
    val size: Long = 0,
    val before: List<Int> = emptyList(),
    val after: List<Int> = emptyList()
) {
    val inLibrary: Boolean get() = region == "image"

    /** Where it is, in the words of the panel. */
    val place: String
        get() = when (region) {
            "image" -> "library"
            "mmap" -> "new memory"
            "java" -> "Java array"
            else -> region
        }

    companion object {
        /** The bytes as text when they read as text, otherwise as hex. */
        fun preview(bytes: List<Int>): String {
            val text = bytes.dropLastWhile { it == 0 }
            return when {
                bytes.all { it == 0 } -> "zeros"
                text.size >= 4 && text.all { it in 0x20..0x7e } ->
                    text.joinToString("", "\"", "\"") { it.toChar().toString() }
                else -> bytes.joinToString(" ") { "%02x".format(it) }
            }
        }
    }
}

data class EmulationReport(
    val function: Long = 0,
    val returned: Boolean = false,
    val stop_reason: String = "",
    val fault: EmuFault? = null,
    val return_value: Long = 0,
    val arg_registers: List<Long> = emptyList(),
    val imports_called: List<EmuImportCall> = emptyList(),
    /** Per-call import log when the `stub_log` option was on. */
    val stub_log: List<EmuStubCall> = emptyList(),
    val writes: List<EmuWrite> = emptyList(),
    val write_bytes: Long = 0,
    val trace: List<EmuTraceStep> = emptyList(),
    /** Targets that found no room left in the 200-entry trace. */
    val trace_dropped: Long = 0,
    /** Memory that is different after the run, the stack left out. */
    val memory_changes: List<EmuMemoryChange> = emptyList(),
    val memory_dropped: Long = 0,
    val strings: List<String> = emptyList(),
    val return_string: String? = null,
    /** The input buffer after the run, as hex. */
    val output: String? = null,
    /** Object the class constructor built and passed as this/self, when asked for. */
    val constructed: Long? = null,
    /** The JNI table handed to a JNI entry point, absent when the function got none. */
    val jni: EmuJniDispatch? = null,
    val warnings: List<String> = emptyList(),
    val summary: String = "",
    val error: String? = null
)

/** One branch on the static path from a function entry to a target offset. */
data class PathDecisionPoint(
    val address: Long = 0,
    /** Condition plus branch, e.g. `cmp w8, #1; b.ne #0x6bc98`. */
    val instruction: String = "",
    /** `TRUE`, `FALSE`, `case N` or `default`. */
    val edge: String = "",
    val target_address: Long = 0
)

/** Static decision-point path to a virtual address inside one function. */
data class PathToOffsetReport(
    val target_address: Long = 0,
    val function_address: Long = 0,
    val function_name: String = "",
    val block_address: Long = 0,
    val function_offset: Long = 0,
    val decision_points: List<PathDecisionPoint> = emptyList(),
    val error: String? = null
)

data class RadarFinding(
    val category: String = "",
    val name: String = "",
    val address: Long = 0,
    val matched_value: String = "",
    val severity: String = "",
    val description: String = ""
)

/** The radar: all findings with one aggregate score (0-100). */
data class RadarReport(
    val total_findings: Int = 0,
    val findings: List<RadarFinding> = emptyList(),
    val radar_score: Int = 0
)

/** One caller -> callee edge of the function graph. */
data class CallGraphRow(
    val from: Long = 0,
    val to: Long = 0,
    val from_name: String = "",
    val to_name: String = "",
    val count: Int = 1
) {
    /** Stable key for LazyColumn, independent of list order. */
    val key: String get() = "$from->$to"
}

data class CallGraph(
    val nodes: Int = 0,
    val edges: Int = 0,
    val truncated: Boolean = false,
    val rows: List<CallGraphRow> = emptyList()
)

/** A group of functions whose normalized code is identical. */
data class CloneGroup(
    val fingerprint: String = "",
    val members: List<Long> = emptyList(),
    val names: List<String> = emptyList(),
    val size: Long = 0
)

/** One function's share of the string heatmap. */
data class StringHeatRow(
    val function: Long = 0,
    val function_name: String = "",
    val strings: Int = 0,
    val sample: List<String> = emptyList()
)

data class StringHeat(
    val rows: List<StringHeatRow> = emptyList(),
    val cells: Int = 0,
    val truncated: Boolean = false
)
