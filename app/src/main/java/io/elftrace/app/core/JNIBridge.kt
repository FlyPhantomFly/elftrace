package io.elftrace.app.core

import com.google.gson.Gson
import io.elftrace.app.core.models.*

class JNIBridge private constructor(private val nativeHandle: Long, val path: String) : java.io.Closeable {

    private val gson = Gson()

    @Volatile
    private var isClosed = false

    /**
     * The native context, for one call.
     *
     * Every call runs on the ViewModel's single native dispatcher, which is also
     * where [close] is queued, so a close cannot land in the middle of a call.
     * This check is the belt to that brace: a call that reaches a closed bridge
     * (a stray thread, a late callback after `onCleared`) throws instead of
     * dereferencing freed native memory and taking the process down with it.
     */
    private val handle: Long
        get() {
            check(!isClosed) { "JNIBridge($path) is closed" }
            return nativeHandle
        }

    companion object {
        init {
            System.loadLibrary("elftrace")
        }

        fun open(path: String): JNIBridge? {
            val handle = init0(path)
            return if (handle != 0L) JNIBridge(handle, path) else null
        }

        // In-app MCP server: the same HTTP transport the desktop binary serves,
        // started and stopped from the UI. Returns JSON.
        @JvmStatic private external fun startMcp0(addr: String, token: String): String

        @JvmStatic private external fun stopMcp0(): Boolean

        @JvmStatic private external fun mcpStatus0(): String

        @JvmStatic private external fun setMcpReadOnly0(readOnly: Boolean)

        @JvmStatic private external fun setCurrentFile0(path: String?, name: String?)

        @JvmStatic private external fun setMcpHomeDir0(path: String?)

        @JvmStatic private external fun setBackendDirs0(sleighHome: String?, cacheDir: String?)

        @JvmStatic private external fun setPluginsDir0(path: String?)

        @JvmStatic private external fun setSignaturesDir0(path: String?)

        fun createToken(tool: String): Long = tokenCreate0(tool)
        fun cancelToken(token: Long): Boolean = tokenCancel0(token)

        /** `{"done","total","message"}` of the call under [token], `{}` once it is over. */
        fun tokenProgress(token: Long): String = tokenProgress0(token)

        fun startMcp(addr: String, token: String): String = startMcp0(addr, token)
        fun stopMcp(): Boolean {
            val stopped = stopMcp0()
            // The switch follows the listener, not the service: publish whatever
            // the native side reports now, so a direct stop (service already
            // gone) cannot leave the dialog showing "Server running".
            McpServer.publishRunning(McpServer.isRunning())
            return stopped
        }
        fun mcpStatus(): String = mcpStatus0()

        /** Read-only mode refuses every MCP tool that patches, renames or writes. */
        fun setMcpReadOnly(readOnly: Boolean) = setMcpReadOnly0(readOnly)

        /**
         * Tells the MCP server which file is open, so tools can omit `path`.
         * `name` is the name the user sees: the cache copy is named by its
         * content hash, so without it an agent would only ever see a hex
         * filename. The server reads the HBC magic itself and reports `kind`
         * as `elf` or `hermes` from `current_file`.
         */
        fun setCurrentFile(path: String?, name: String? = null) = setCurrentFile0(path, name)

        /**
         * The one folder the AI may read and write. The engine resolves every
         * relative path against it and denies anything outside it, so this is
         * the whole of the agent's filesystem access.
         */
        fun setMcpHomeDir(path: String?) = setMcpHomeDir0(path)

        /**
         * Points the native decompiler backend at the app's own directories: the
         * processor spec and the scratch dir for the image it decompiles.
         */
        fun setBackendDirs(sleighHome: String?, cacheDir: String?) =
            setBackendDirs0(sleighHome, cacheDir)

        /**
         * The folder `list_plugins` and `run_plugin <id>` read: the bundled
         * manifests, unpacked by [NativeBackend]. `ELFTRACE_PLUGINS_DIR`, when
         * set, still wins.
         */
        fun setPluginsDir(path: String?) = setPluginsDir0(path)
        fun setSignaturesDir(path: String?) = setSignaturesDir0(path)

        // Native Links: the APK's DEX `native` declarations against its `.so`
        // exports and `RegisterNatives` tables, as flat rows.
        @JvmStatic private external fun apkNativeLinks0(paths: String): String

        /** All APKs of one app together: its libraries can be in a split. */
        fun apkNativeLinks(paths: List<String>): NativeLinksReport? {
            val json = try {
                apkNativeLinks0(paths.joinToString("\n"))
            } catch (_: Throwable) {
                return null
            }
            return try {
                Gson().fromJson(json, NativeLinksReport::class.java)
            } catch (_: Exception) {
                null
            }
        }

        // Package screen: the APK summary, and DEX files unpacked once per
        // package and asked about by session. All return JSON.
        @JvmStatic private external fun apkInfo0(path: String): String

        @JvmStatic private external fun dexOpen0(paths: Array<String>, token: Long): String

        @JvmStatic private external fun dexQuery0(session: Long, query: String, token: Long): String

        @JvmStatic private external fun dexClose0(session: Long): Boolean

        @JvmStatic private external fun dexWritePatched0(session: Long, edits: String, dir: String, token: Long): String

        @JvmStatic private external fun apkComponents0(path: String): String

        @JvmStatic private external fun apkResources0(path: String, query: String): String

        fun apkInfo(path: String): String = apkInfo0(path)
        fun apkComponents(path: String): String = apkComponents0(path)
        fun apkResources(path: String, query: String): String = apkResources0(path, query)
        fun dexOpen(paths: List<String>, token: Long): String = dexOpen0(paths.toTypedArray(), token)
        fun dexQuery(session: Long, query: String, token: Long): String = dexQuery0(session, query, token)
        fun dexClose(session: Long): Boolean = dexClose0(session)
        fun dexWritePatched(session: Long, edits: String, dir: String, token: Long): String =
            dexWritePatched0(session, edits, dir, token)

        @JvmStatic private external fun manifestPreview0(
            paths: Array<String>, labels: Array<String>, edits: String, token: Long
        ): String

        @JvmStatic private external fun manifestApply0(
            paths: Array<String>, labels: Array<String>, dir: String, edits: String, token: Long
        ): String

        fun manifestPreview(paths: List<String>, labels: List<String>, edits: String, token: Long): String =
            manifestPreview0(paths.toTypedArray(), labels.toTypedArray(), edits, token)

        fun manifestApply(paths: List<String>, labels: List<String>, dir: String, edits: String, token: Long): String =
            manifestApply0(paths.toTypedArray(), labels.toTypedArray(), dir, edits, token)

        // Code export: runs on a copy of the library ([exportOpen]), so it
        // needs neither the handle nor the native dispatcher. All return JSON.
        @JvmStatic private external fun exportOpen0(handle: Long): String

        @JvmStatic private external fun exportCount0(session: Long, options: String, token: Long): String

        @JvmStatic private external fun exportRun0(session: Long, options: String, output: String, token: Long): String

        @JvmStatic private external fun exportClose0(session: Long): Boolean

        fun exportCount(session: Long, options: String, token: Long): String = exportCount0(session, options, token)
        fun exportRun(session: Long, options: String, output: String, token: Long): String =
            exportRun0(session, options, output, token)
        fun exportClose(session: Long): Boolean = exportClose0(session)

        @JvmStatic private external fun searchCode0(session: Long, query: String, from: Long, max: Long, token: Long): String

        /** Search functions `from..from+max` of an export session ([exportOpen]); JSON with hits and `next`. */
        fun searchCode(session: Long, query: String, from: Int, max: Int, token: Long): String =
            searchCode0(session, query, from.toLong(), max.toLong(), token)

        @JvmStatic private external fun init0(path: String): Long

        @JvmStatic private external fun finalize0(handle: Long)

        @JvmStatic private external fun info0(handle: Long, flag: Boolean): String
        @JvmStatic private external fun fullListing0(handle: Long, maxInstructions: Long): String
        @JvmStatic private external fun callGraph0(handle: Long, maxEdges: Long): String
        @JvmStatic private external fun securityRadar0(handle: Long): String
        @JvmStatic private external fun findClones0(handle: Long): String
        @JvmStatic private external fun stringHeatmap0(handle: Long): String
        @JvmStatic private external fun signatureTool0(handle: Long, mode: String, payload: String): String

        @JvmStatic private external fun disasm0(handle: Long, address: Long, size: Long, thumb: Boolean): String

        @JvmStatic private external fun dec0(mode: Int, handle: Long, address: Long, token: Long = 0L): String

        @JvmStatic private external fun tokenCreate0(tool: String): Long

        @JvmStatic private external fun tokenCancel0(token: Long): Boolean

        @JvmStatic private external fun tokenProgress0(token: Long): String

        @JvmStatic private external fun strings0(handle: Long): String

        @JvmStatic private external fun registerNatives0(handle: Long): String

        @JvmStatic private external fun write0(handle: Long, address: Long, bytes: ByteArray): Boolean

        @JvmStatic private external fun save0(handle: Long): ByteArray

        @JvmStatic private external fun readBytes0(handle: Long, address: Long, length: Int): ByteArray

        // Native Cross-References (XREF) & Call Hierarchy
        @JvmStatic private external fun getXrefs(handle: Long, address: Long): String

        @JvmStatic private external fun getHierarchy(handle: Long, address: Long): String

        @JvmStatic private external fun traceValue0(handle: Long, address: Long, target: String): String

        @JvmStatic private external fun pathToOffset0(handle: Long, address: Long): String

        @JvmStatic private external fun readCrash0(handle: Long, text: String, name: String): String

        @JvmStatic private external fun prepareXrefs0(handle: Long): Long

        // Quick Patcher
        @JvmStatic private external fun quickPatch(handle: Long, address: Long, patchType: Int, thumb: Boolean): String

        // Unity Il2Cpp Metadata Resolvers
        @JvmStatic private external fun loadScriptJson(handle: Long, path: String): Int

        @JvmStatic private external fun loadGlobalMetadata(handle: Long, path: String): Int

        // Function Renaming
        @JvmStatic private external fun renameFunction(handle: Long, address: Long, newName: String): Boolean

        @JvmStatic private external fun renameFunctions0(handle: Long, names: String): Int

        @JvmStatic private external fun setVariables0(handle: Long, variables: String): Int

        @JvmStatic private external fun setVariable0(handle: Long, address: Long, variable: String, name: String, type: String): String?

        // The bundled and the user's signature libraries against the open file.
        @JvmStatic private external fun identifyFunctions0(handle: Long, token: Long): String

        // Bytes or text anywhere the open file maps, edits included.
        @JvmStatic private external fun findBytes0(
            handle: Long,
            query: String,
            text: Boolean,
            limit: Int,
            token: Long
        ): String

        // In-Place Instruction Assembler
        @JvmStatic private external fun security0(handle: Long, token: Long): String

        @JvmStatic private external fun assemblePatch(handle: Long, address: Long, text: String): String

        @JvmStatic private external fun previewPatch(handle: Long, address: Long, text: String): String?

        @JvmStatic private external fun patchIdeas(handle: Long, address: Long): String?

        // JSON Signature & Patch Plugins
        @JvmStatic private external fun runPlugin(handle: Long, pluginJson: String, token: Long): String

        @JvmStatic private external fun applyPluginPatch(handle: Long, address: Long, mode: String, value: String): String

        // Patch Propagation (ExactClone / Callers)
        @JvmStatic private external fun propagatePatch(
            handle: Long,
            seedAddr: Long,
            mode: Int,
            patchMode: String,
            patchValue: String,
            dryRun: Boolean
        ): String

        // Undo: revert the most recent in-place patch.
        @JvmStatic private external fun undoLast(handle: Long): Long

        @JvmStatic private external fun undoLen(handle: Long): Int

        // Function discovery for stripped binaries (recovers sub_XXXXXXXX).
        @JvmStatic private external fun discoverFunctions(handle: Long, maxScanned: Long): String

        // Build diff against a second .so on disk; returns a JSON report.
        @JvmStatic private external fun diffBuilds0(
            handle: Long,
            otherPath: String,
            limit: Int,
            detailLimit: Int
        ): String

        // Unicorn emulation of one function. argsJson: {"args":[..], "stack_string":".."}.
        @JvmStatic private external fun emulateFunction(handle: Long, address: Long, argsJson: String, token: Long = 0L): String

        // Hermes bytecode sessions. One handle per bundle, separate from the ELF
        // context above; the declarations live here because the JNI exports are
        // named after this class.
        //
        // These must stay `private`, like the ELF natives above, and be reached
        // through the wrappers below. `internal` makes Kotlin mangle the JVM
        // name (`hbcOpen0$app`), and JNI then looks for
        // `Java_..._JNIBridge_hbcOpen0_00024app`, which libelftrace.so does not
        // export: an UnsatisfiedLinkError on the first bundle opened.
        @JvmStatic private external fun hbcOpen0(bytes: ByteArray, name: String): Long

        @JvmStatic private external fun hbcOpenPath0(path: String, name: String): Long

        @JvmStatic private external fun hbcLastError0(): String

        @JvmStatic private external fun hbcSummary0(handle: Long): String

        @JvmStatic private external fun hbcFunctions0(handle: Long, offset: Int, limit: Int, filter: String): String

        @JvmStatic private external fun hbcStrings0(handle: Long, offset: Int, limit: Int, filter: String): String

        @JvmStatic private external fun hbcStringXrefs0(handle: Long, stringId: Int): String

        @JvmStatic private external fun hbcFunctionCalls0(handle: Long, functionId: Int): String

        @JvmStatic private external fun hbcDisasm0(handle: Long, functionId: Int): String

        @JvmStatic private external fun hbcDecompile0(handle: Long, functionId: Int, token: Long = 0L): String

        @JvmStatic private external fun hbcPatchFunction0(handle: Long, functionId: Int, hasm: String): String

        @JvmStatic private external fun hbcPatchString0(handle: Long, stringId: Int, text: String): String

        @JvmStatic private external fun hbcPreviewString0(handle: Long, stringId: Int, text: String, token: Long): String

        @JvmStatic private external fun hbcDiffBuilds0(handle: Long, otherPath: String, limit: Int, detailLimit: Int, token: Long): String

        @JvmStatic private external fun hbcExportOpen0(handle: Long): String

        @JvmStatic private external fun hbcHex0(handle: Long, offset: Long, length: Long): String

        @JvmStatic private external fun hbcBytes0(handle: Long): ByteArray

        @JvmStatic private external fun hbcClose0(handle: Long)

        internal fun hbcOpen(bytes: ByteArray, name: String): Long = hbcOpen0(bytes, name)
        internal fun hbcOpenPath(path: String, name: String): Long = hbcOpenPath0(path, name)
        internal fun hbcLastError(): String = hbcLastError0()
        internal fun hbcSummary(handle: Long): String = hbcSummary0(handle)
        internal fun hbcFunctions(handle: Long, offset: Int, limit: Int, filter: String): String =
            hbcFunctions0(handle, offset, limit, filter)
        internal fun hbcStrings(handle: Long, offset: Int, limit: Int, filter: String): String =
            hbcStrings0(handle, offset, limit, filter)
        internal fun hbcStringXrefs(handle: Long, stringId: Int): String =
            hbcStringXrefs0(handle, stringId)
        internal fun hbcFunctionCalls(handle: Long, functionId: Int): String =
            hbcFunctionCalls0(handle, functionId)
        internal fun hbcDisasm(handle: Long, functionId: Int): String = hbcDisasm0(handle, functionId)
        internal fun hbcDecompile(handle: Long, functionId: Int, token: Long = 0L): String = hbcDecompile0(handle, functionId, token)
        internal fun hbcPatchFunction(handle: Long, functionId: Int, hasm: String): String =
            hbcPatchFunction0(handle, functionId, hasm)
        internal fun hbcPatchString(handle: Long, stringId: Int, text: String): String =
            hbcPatchString0(handle, stringId, text)
        internal fun hbcPreviewString(handle: Long, stringId: Int, text: String, token: Long): String =
            hbcPreviewString0(handle, stringId, text, token)
        internal fun hbcDiffBuilds(handle: Long, otherPath: String, limit: Int, detailLimit: Int, token: Long): String =
            hbcDiffBuilds0(handle, otherPath, limit, detailLimit, token)
        internal fun hbcExportOpen(handle: Long): String = hbcExportOpen0(handle)
        internal fun hbcHex(handle: Long, offset: Long, length: Long): String = hbcHex0(handle, offset, length)
        internal fun hbcBytes(handle: Long): ByteArray = hbcBytes0(handle)
        internal fun hbcClose(handle: Long) = hbcClose0(handle)
    }

    /** What [assemblePatch] would do; nothing is written. */
    fun previewPatch(address: Long, text: String): PatchPreview =
        gson.fromJson(previewPatch(handle, address, text), PatchPreview::class.java)
            ?: PatchPreview(error = "The library is closed")

    /** Changes that suit the instruction at [address]. */
    fun patchIdeas(address: Long): List<PatchIdea> =
        gson.fromJson(patchIdeas(handle, address), Array<PatchIdea>::class.java).orEmpty().toList()

    fun assemblePatch(address: Long, text: String): PatchResult {
        val json = assemblePatch(handle, address, text)
        return try {
            gson.fromJson(json, PatchResult::class.java) ?: PatchResult(error = "Unknown error")
        } catch (e: Exception) {
            PatchResult(error = e.message)
        }
    }

    fun getInfo(): ElfInfo {
        val json = info0(handle, false)
        return try {
            gson.fromJson(json, ElfInfo::class.java) ?: ElfInfo()
        } catch (e: Exception) {
            ElfInfo()
        }
    }

    /** Whole-image IDA-style listing (code, data lines, function banners). */
    fun fullListing(maxInstructions: Long): FullListing {
        val json = fullListing0(handle, maxInstructions)
        return try {
            gson.fromJson(json, FullListing::class.java) ?: FullListing()
        } catch (_: Exception) {
            FullListing()
        }
    }

    fun disassemble(address: Long, size: Long = 128, thumb: Boolean = false): List<Instruction> {
        val json = disasm0(handle, address, size, thumb)
        return try {
            gson.fromJson(json, CodeIns::class.java)?.data ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun callGraph(maxEdges: Long = 20_000): CallGraph {
        val json = callGraph0(handle, maxEdges)
        return try {
            gson.fromJson(json, CallGraph::class.java) ?: CallGraph()
        } catch (_: Exception) {
            CallGraph()
        }
    }

    /** Anti-analysis radar: findings with a 0-100 score. */
    fun securityRadar(): RadarReport {
        val json = securityRadar0(handle)
        return try {
            gson.fromJson(json, RadarReport::class.java) ?: RadarReport()
        } catch (_: Exception) {
            RadarReport()
        }
    }

    /** Groups of functions whose normalized code is identical. */
    fun findClones(): List<CloneGroup> {
        val json = findClones0(handle)
        return try {
            gson.fromJson(json, Array<CloneGroup>::class.java)?.toList() ?: emptyList()
        } catch (_: Exception) {
            emptyList()
        }
    }

    /** Per-function string counts, busiest first. */
    fun stringHeatmap(): StringHeat {
        val json = stringHeatmap0(handle)
        return try {
            gson.fromJson(json, StringHeat::class.java) ?: StringHeat()
        } catch (_: Exception) {
            StringHeat()
        }
    }

    /** Build a signature file from this binary. */
    fun buildSignatures(): String = signatureTool0(handle, "build", "")

    /** Name unnamed functions from a signature file, returning the report. */
    fun identifySignatures(signaturesJson: String): IdentifyReport {
        val json = signatureTool0(handle, "identify", signaturesJson)
        return try {
            gson.fromJson(json, IdentifyReport::class.java) ?: IdentifyReport()
        } catch (_: Exception) {
            IdentifyReport()
        }
    }

    /** C pseudocode for one function: structured, `switch` recovered (mode 4). */
    fun decompile(address: Long, token: Long = 0L): String {
        return dec0(4, handle, address, token)
    }

    /** Copies the library as it is now, edits included, for [exportRun]. */
    fun exportOpen(): String = exportOpen0(handle)

    /**
     * The same structured listing from the in-house decompiler (mode 5). The
     * Ghidra backend loads its sleigh spec on first use, which can take minutes
     * on a phone; this text is ready immediately and is used when [decompile]
     * has nothing to show.
     */
    fun decompileInHouse(address: Long, token: Long = 0L): String {
        return dec0(5, handle, address, token)
    }

    fun getFlowchartText(address: Long, token: Long = 0L): String {
        return dec0(3, handle, address, token) // Mode 3: Control flow graph
    }

    fun getStrings(): List<StringItem> {
        val json = strings0(handle)
        return try {
            gson.fromJson(json, SData::class.java)?.data ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    /** The `RegisterNatives` table found in `JNI_OnLoad`, if the library has one. */
    fun registerNatives(): List<RegisterNative> {
        val json = try {
            registerNatives0(handle)
        } catch (_: Throwable) {
            return emptyList()
        }
        return try {
            gson.fromJson(json, RegisterNativeList::class.java)?.data ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    /** Returns true only if the native patch actually landed (mapped + in-bounds). */
    fun patchBytes(address: Long, bytes: ByteArray): Boolean {
        return write0(handle, address, bytes)
    }

    fun saveBinary(): ByteArray {
        return save0(handle)
    }

    fun readBytes(address: Long, length: Int = 1024): ByteArray {
        return readBytes0(handle, address, length)
    }

    fun getXrefs(address: Long): List<XRefItem> {
        val json = getXrefs(handle, address)
        return try {
            gson.fromJson(json, XRefResponse::class.java)?.refs ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun getHierarchy(address: Long): CallHierarchy {
        val json = getHierarchy(handle, address)
        return try {
            gson.fromJson(json, CallHierarchy::class.java) ?: CallHierarchy()
        } catch (e: Exception) {
            CallHierarchy()
        }
    }

    /** Definition chain and uses of [target] (`x0`, `w0`, `[sp, #8]`) in the function containing [address]. */
    fun traceValue(address: Long, target: String): TraceValueReport {
        val json = try {
            traceValue0(handle, address, target)
        } catch (e: Exception) {
            return TraceValueReport(target = target, error = e.message ?: "Trace failed")
        }
        return try {
            gson.fromJson(json, TraceValueReport::class.java)
                ?: TraceValueReport(target = target, error = "Empty trace response")
        } catch (e: Exception) {
            TraceValueReport(target = target, error = e.message ?: "Invalid trace response")
        }
    }

    /** Indexes the library's branches so callers are found at once; -1 when it is too large. */
    fun prepareXrefs(): Long = try {
        prepareXrefs0(handle)
    } catch (e: Throwable) {
        -1L
    }

    /** The frames of a crash report, those of this library named. [name] is the file name the user knows. */
    fun readCrash(text: String, name: String): CrashReport {
        val json = try {
            readCrash0(handle, text, name)
        } catch (e: Exception) {
            return CrashReport(error = e.message ?: "The report could not be read")
        }
        return try {
            gson.fromJson(json, CrashReport::class.java) ?: CrashReport(error = "The engine gave no answer")
        } catch (e: Exception) {
            CrashReport(error = e.message ?: "The engine gave a bad answer")
        }
    }

    /** Static branch decisions on the path from the function entry to [address]. */
    fun pathToOffset(address: Long): PathToOffsetReport {
        val json = try {
            pathToOffset0(handle, address)
        } catch (e: Exception) {
            return PathToOffsetReport(error = e.message ?: "Path lookup failed")
        }
        return try {
            val report = gson.fromJson(json, PathToOffsetReport::class.java)
                ?: return PathToOffsetReport(error = "Empty path response")
            report.copy(
                function_name = report.function_name.orEmpty(),
                decision_points = report.decision_points.orEmpty()
            )
        } catch (e: Exception) {
            PathToOffsetReport(error = e.message ?: "Bad path response")
        }
    }

    fun quickPatch(address: Long, patchType: Int, isThumb: Boolean = false): PatchResult {
        val json = quickPatch(handle, address, patchType, isThumb)
        return try {
            gson.fromJson(json, PatchResult::class.java) ?: PatchResult(error = "Unknown error")
        } catch (e: Exception) {
            PatchResult(error = e.message)
        }
    }

    fun loadGlobalMetadata(path: String): Int {
        return loadGlobalMetadata(handle, path)
    }

    fun loadScriptJson(path: String): Int {
        return loadScriptJson(handle, path)
    }

    fun renameFunction(address: Long, newName: String): Boolean {
        return renameFunction(handle, address, newName)
    }

    /** Many names at once; restoring a file or a library's functions can be tens of thousands. */
    fun renameFunctions(names: List<Pair<Long, String>>): Boolean {
        if (names.isEmpty()) return true
        val json = gson.toJson(names.map { (address, name) -> listOf(address, name) })
        return renameFunctions0(handle, json) == names.size
    }

    /** The saved variables of the open file, replacing the engine's. */
    fun setVariables(variables: List<io.elftrace.app.core.db.VariableRecord>): Int {
        val json = gson.toJson(
            variables.map { mapOf("function" to it.function, "variable" to it.variable, "name" to it.name, "type" to it.type) }
        )
        return setVariables0(handle, json)
    }

    /**
     * Names and types the variable of the function at [address]: the function's
     * start, or the engine's reason it refused.
     */
    fun setVariable(address: Long, variable: String, name: String, type: String): Result<Long> {
        val reply = setVariable0(handle, address, variable, name, type) ?: return Result.failure(IllegalStateException("No answer"))
        return reply.toLongOrNull()?.let { Result.success(it) }
            ?: Result.failure(IllegalArgumentException(reply.removePrefix("error: ")))
    }

    /** [query] is a byte pattern (`ff 03 ?? f?`), or plain text when [text] is set. */
    fun findBytes(query: String, text: Boolean, limit: Int, token: Long): ByteMatches = try {
        gson.fromJson(findBytes0(handle, query, text, limit, token), ByteMatches::class.java)
            ?: ByteMatches(error = "Empty reply")
    } catch (e: Exception) {
        ByteMatches(error = e.message ?: "The reply could not be read")
    }

    fun security(token: Long): SecurityReport = try {
        Gson().fromJson(security0(handle, token), SecurityReport::class.java)
            ?: SecurityReport(error = "The engine gave no answer")
    } catch (e: Exception) {
        SecurityReport(error = e.message ?: "The library could not be checked")
    }

    fun identifyFunctions(token: Long): IdentifyReport = try {
        gson.fromJson(identifyFunctions0(handle, token), IdentifyReport::class.java)
            ?: IdentifyReport(error = "Empty reply")
    } catch (e: Exception) {
        IdentifyReport(error = e.message ?: "The reply could not be read")
    }

    /**
     * Recover function starts from direct call instructions and install them as
     * `sub_XXXXXXXX` symbols. `maxScanned` bounds how much executable code is
     * decoded (default 32 MiB). Call [getInfo] afterwards to see them.
     */
    fun discoverFunctions(maxScanned: Long = 32L * 1024 * 1024): DiscoveryResult {
        val json = discoverFunctions(handle, maxScanned)
        return try {
            gson.fromJson(json, DiscoveryResult::class.java)
                ?: DiscoveryResult(error = "Empty discovery response")
        } catch (e: Exception) {
            DiscoveryResult(error = e.message)
        }
    }

    /**
     * Compare the open image against [otherPath]: function names, basic blocks,
     * strings and calls across builds. `limit` is how many rows the report
     * carries and `detailLimit` how many side-by-side rows each changed
     * function gets. Nothing is patched or written.
     */
    fun diffBuilds(otherPath: String, limit: Int = 200, detailLimit: Int = 40): BuildDiffReport {
        val json = try {
            diffBuilds0(handle, otherPath, limit, detailLimit)
        } catch (e: Exception) {
            return BuildDiffReport(error = e.message ?: "Build diff failed")
        }
        return try {
            gson.fromJson(json, BuildDiffReport::class.java)
                ?: BuildDiffReport(error = "Empty build diff response")
        } catch (e: Exception) {
            BuildDiffReport(error = e.message ?: "Bad build diff response")
        }
    }

    /** [token] is from [createToken]; cancelling it ends the run with an error. */
    fun runPlugin(pluginJson: String, token: Long): PluginReport {
        val json = runPlugin(handle, pluginJson, token)
        return try {
            gson.fromJson(json, PluginReport::class.java) ?: PluginReport(error = "Empty plugin response")
        } catch (e: Exception) {
            PluginReport(error = e.message)
        }
    }

    fun applyPluginPatch(address: Long, mode: String, value: String): PatchResult {
        val json = applyPluginPatch(handle, address, mode, value)
        return try {
            gson.fromJson(json, PatchResult::class.java) ?: PatchResult(error = "Unknown error")
        } catch (e: Exception) {
            PatchResult(error = e.message)
        }
    }

    /**
     * Patch Propagation. `mode` 1 = ExactClone, 2 = Callers. `dryRun` returns
     * candidates without writing. Never blind-applies: the UI reviews first.
     */
    fun propagatePatch(
        seedAddr: Long,
        mode: Int,
        patchMode: String,
        patchValue: String,
        dryRun: Boolean = false
    ): PatchPropagationReport {
        val json = propagatePatch(handle, seedAddr, mode, patchMode, patchValue, dryRun)
        return try {
            gson.fromJson(json, PatchPropagationReport::class.java)
                ?: PatchPropagationReport(error = "Empty propagation response")
        } catch (e: Exception) {
            PatchPropagationReport(error = e.message)
        }
    }

    /**
     * Run one function (AArch64, ARM32 or x86) on Unicorn. `address` is the
     * image-relative virtual address to start at (prefer a function start). `argsJson` is
     * optional: `{"args":["0x1","42"], "stack_string":"hello"}`. The report
     * carries the return value, imports called, memory writes and any strings
     * the function built. Nothing is patched: emulation never writes the file.
     */
    fun emulateFunction(address: Long, argsJson: String = "{}", token: Long = 0L): EmulationReport {
        val json = emulateFunction(handle, address, argsJson, token)
        return try {
            gson.fromJson(json, EmulationReport::class.java)
                ?: EmulationReport(error = "Empty emulation response")
        } catch (e: Exception) {
            EmulationReport(error = e.message)
        }
    }

    /** Returns the reverted address, or -1 if nothing to undo. */
    fun undoLast(): Long = undoLast(handle)

    /** Number of reversible patches recorded (0 = nothing to undo). */
    fun undoLen(): Int = undoLen(handle)

    override fun close() {
        // Synchronised so a close queued from teardown cannot interleave with a
        // second close. The flag is set before the native free: a caller that
        // races in afterwards sees "closed" instead of a dangling handle.
        synchronized(this) {
            if (isClosed) return
            isClosed = true
        }
        if (nativeHandle != 0L) finalize0(nativeHandle)
    }

    // NOTE: no Kotlin finalize() override. It ran on the GC finalizer thread,
    // racing the native dispatcher and causing use-after-free on ElfContext.
    // Callers must call close() explicitly (the ViewModel does this in
    // loadElf() and onCleared()).
}
