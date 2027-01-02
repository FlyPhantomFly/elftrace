package io.elftrace.app.viewmodel

import android.app.Application
import android.content.Context
import android.net.Uri
import android.util.Log
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.core.content.edit
import androidx.core.net.toUri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.elftrace.app.BuildConfig
import io.elftrace.app.core.AndroidUpdateSteps
import io.elftrace.app.core.ApkBuilder
import io.elftrace.app.core.BinaryExport
import io.elftrace.app.core.CodeExportException
import io.elftrace.app.core.CodeHit
import io.elftrace.app.core.CodeSearchException
import io.elftrace.app.core.FontImport
import io.elftrace.app.core.HermesBridge
import io.elftrace.app.core.ImageColor
import io.elftrace.app.core.InputCache
import io.elftrace.app.core.InputShelf
import io.elftrace.app.core.JNIBridge
import io.elftrace.app.core.McpServer
import io.elftrace.app.core.MessageAction
import io.elftrace.app.core.Messages
import io.elftrace.app.core.NativeCodeExportEngine
import io.elftrace.app.core.NativeCodeSearchEngine
import io.elftrace.app.core.NativePackageEngine
import io.elftrace.app.core.PackageInstall
import io.elftrace.app.core.PackageMember
import io.elftrace.app.core.PluginShelf
import io.elftrace.app.core.RebuildKey
import io.elftrace.app.core.RebuiltPackage
import io.elftrace.app.core.SearchKind
import io.elftrace.app.core.UpdateDownload
import io.elftrace.app.core.db.BookmarkRecord
import io.elftrace.app.core.db.KIND_ELF
import io.elftrace.app.core.db.KIND_HERMES
import io.elftrace.app.core.db.KIND_PACKAGE
import io.elftrace.app.core.db.SessionRecord
import io.elftrace.app.core.db.WorkspaceStore
import io.elftrace.app.core.installedPaths
import io.elftrace.app.core.models.*
import io.elftrace.app.core.readAtMost
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

sealed class Screen(
    /** How it is saved. */
    val route: String
) {
    object Files : Screen("files")
    object Code : Screen("code")
    object Analysis : Screen("analysis")
    object Plugins : Screen("plugins")
}

/**
 * An opened package, remembered so Native Links can read its DEX and libraries
 * without going through the picker again. Installed apps and split packages
 * arrive as real paths; a SAF pick arrives as a URI and is copied to the cache
 * once, because the native side opens packages by filesystem path.
 */
data class ApkSource(
    val label: String,
    val paths: List<String> = emptyList(),
    val uri: String? = null,
    /** Known for an installed app. */
    val packageName: String? = null
) {
    val key: String get() = paths.joinToString("|") + "|" + (uri ?: "")
}

/** [ELFTraceViewModel.nativeLinkOpening] while the libraries are being scanned. */
internal const val NATIVE_LOOKUP = "native-lookup"

/** The implementation of one `native` method to open: arm64 before the rest. */
internal fun nativeImplementation(
    rows: List<NativeLinkRow>, className: String, name: String, signature: String
): NativeLinkRow? = rows
    .filter {
        it.implemented &&
            it.methodName == name &&
            it.signature == signature &&
            it.className.replace('.', '/') == className
    }
    .minByOrNull {
        listOf("arm64-v8a", "x86_64", "armeabi-v7a", "x86").indexOf(it.abi).let { i ->
            if (i <
                0
            ) {
                9
            } else {
                i
            }
        }
    }

class ELFTraceViewModel(app: Application) : AndroidViewModel(app) {

    // `application` is private in AndroidViewModel (newer lifecycle), so keep
    // our own reference for asset loading.
    private val appContext: Application = app

    // Here rather than on a screen: a check or a download goes on while the
    // user changes tabs.
    val updateChecker = UpdateChecker(BuildConfig.VERSION_NAME)

    /** AppActivity sets this; Android's install question is only asked while it is true. */
    val appOnScreen = MutableStateFlow(false)

    val updateInstaller by lazy {
        UpdateInstaller(viewModelScope, AndroidUpdateSteps(appContext), awaitOnScreen = { appOnScreen.first { it } })
    }

    fun checkForUpdate() {
        viewModelScope.launch { updateChecker.checkForUpdate() }
    }

    init {
        // An install that finished, or a download of an earlier run, leaves an APK behind.
        viewModelScope.launch(Dispatchers.IO) { UpdateDownload.clear(appContext.cacheDir) }
    }

    // / Single-threaded dispatcher for all native (JNI) calls. `ElfContext` and
    // / its Unicorn engine are not thread-safe; one thread avoids data races and
    // / concurrent `&`/`&mut` aliasing. Every Hermes call (`disasm`, `decompile`,
    // / `hex`, `patch`) runs here too, never on the main thread: a 50 KB
    // / function's HASM takes seconds to produce and would ANR the UI.
    private val nativeDispatcher = Dispatchers.IO.limitedParallelism(1)

    /**
     * Teardown runs on [nativeDispatcher], not the main thread. `viewModelScope`
     * is canceled before `onCleared`, but a JNI call already executing is not
     * interrupted — closing the handle on the main thread would free the
     * `ElfContext` under it. Queueing the close on the same single-threaded
     * dispatcher serializes it behind whatever native call is in flight.
     */
    private val teardownScope = CoroutineScope(SupervisorJob() + nativeDispatcher)

    /** Workspace storage: recent files, last position, renames, bookmarks, journal. */
    private val store = WorkspaceStore.create(app)

    /** Content-hash key of the open binary; empty until [loadElf] succeeds. */
    private var sessionKey: String = ""

    /** The same for a bundle, which has no session of names and patches. */
    private var hermesKey: String = ""

    /** The open bundle's edits; only used on the native thread. */
    private val hermesEdits = HermesEdits(store)
    private val _hermesEditCount = MutableStateFlow(HermesEditCount())
    val hermesEditCount: StateFlow<HermesEditCount> = _hermesEditCount.asStateFlow()

    private val shelf = InputShelf(
        inputs = File(app.cacheDir, InputCache.FOLDER),
        pinned = File(app.filesDir, "pinned"),
        scripts = File(app.filesDir, "il2cpp")
    )

    /** The files the app remembers and the sheet that manages them. */
    val recentFiles: RecentFiles = RecentFiles(
        scope = viewModelScope,
        store = store,
        shelf = shelf,
        io = Dispatchers.IO,
        openKey = { sessionKey.ifEmpty { hermesKey } },
        inUse = { (listOfNotNull(currentDocumentPath()) + _apkSource.value?.paths.orEmpty()).toSet() },
        reopen = {
            _bridge.value?.path?.let { loadElf(it, currentFileName.value, knownKey = sessionKey, origin = _origin.value) }
                ?: hermesPath?.let { loadHermes(it, currentFileName.value, knownKey = hermesKey, origin = _origin.value) }
        },
        packageChanged = { key -> viewModelScope.launch { packageBrowser.editsChanged(key) } },
        installed = { name -> installedPaths(app.packageManager, name) != null },
        publish = { name, bytes -> BinaryExport.toDownloads(app, name, bytes) }
    )

    /** Names and bookmarks carried from an earlier build of the open library (idea 61). */
    val carryOver = CarryOver(
        scope = viewModelScope,
        store = store,
        native = nativeDispatcher,
        openKey = { if (_bridge.value != null) sessionKey else "" },
        openName = { currentFileName.value },
        compare = { path ->
            _bridge.value?.diffBuilds(path, limit = 1_000_000, detailLimit = 1)
                ?: io.elftrace.app.core.models.BuildDiffReport(error = "No library is open")
        },
        locate = { recentFiles.locate(it) },
        reopen = {
            _bridge.value?.path?.let { loadElf(it, currentFileName.value, knownKey = sessionKey, origin = _origin.value) }
        }
    )

    private val _bookmarks = MutableStateFlow<List<BookmarkRecord>>(emptyList())
    val bookmarks: StateFlow<List<BookmarkRecord>> = _bookmarks.asStateFlow()

    private val _variables = MutableStateFlow<List<io.elftrace.app.core.db.VariableRecord>>(emptyList())

    /** The names and types the user gave variables of the open library. */
    val variables: StateFlow<List<io.elftrace.app.core.db.VariableRecord>> = _variables.asStateFlow()

    /** The start screen's drawing was played in this run of the app. */
    var greeted = false

    private val lastPlaces = LastPlaceStore(app)

    /** Where the last run of the app ended, until a file is open. */
    private val _lastPlace = MutableStateFlow(lastPlaces.load())
    val lastPlace: StateFlow<LastPlace?> = _lastPlace.asStateFlow()

    /** Set while the file of [lastPlace] opens: the screen and tab to show then. */
    private var resuming: LastPlace? = null

    /** The app goes out of sight, and Android may end it there. */
    fun rememberPlace() {
        val key = sessionKey.ifEmpty { hermesKey }
        if (key.isEmpty() || (_bridge.value == null && hermesBridge == null)) return
        val here = here()
        val place = LastPlace(key, here.screen, here.codeTab, here.analysisTab, here.name, here.bundleFunction)
        lastPlaces.save(place)
        _lastPlace.value = place
    }

    /** Opens [session] at the screen and function [lastPlace] names. */
    fun resume(session: SessionRecord, onComplete: (Boolean) -> Unit) {
        resuming = _lastPlace.value?.takeIf { it.fileKey == session.fileKey }
        openRecent(session, onComplete)
    }

    /** The file is open: shows the place it was left at, if that was asked for. */
    private fun finishResuming(key: String) {
        val place = resuming?.takeIf { it.fileKey == key }
        resuming = null
        if (place == null) return
        codeSubTab.value = place.codeTab
        analysisSubTab.value = place.analysisTab
        _currentScreen.value = place.screen
        place.bundleFunction?.let { selectHermesFunction(it) }
    }

    /** Every way back and forward. */
    val trail = Trail()

    /**
     * The address the reader is at inside the open function, as the code tabs
     * scroll. Another tab, and a return to this function, open there.
     */
    val readingAt = MutableStateFlow(0L)

    /** Where the user is now. */
    fun here() = Place(
        screen = _currentScreen.value,
        codeTab = codeSubTab.value,
        analysisTab = analysisSubTab.value,
        address = _currentAddress.value,
        name = _selectedSymbolName.value,
        row = readingAt.value,
        bundleFunction = _hermesSelected.value?.id
    )

    /**
     * A caller the Flowchart jumped out of, so its header can offer ← back.
     * [blockId] is the block the jump started from, so the return lands there.
     */
    data class FlowchartNavPoint(val address: Long, val name: String, val blockId: Int? = null)

    private val _flowchartNavHistory = MutableStateFlow<List<FlowchartNavPoint>>(emptyList())

    /**
     * Function and block the Flowchart must center and select after
     * [flowchartBack]: the one the jump left, so a return lands where the reader
     * was rather than on Block 0. [address] identifies the caller's own graph,
     * since block ids repeat across functions. The screen clears it once it has
     * moved the view.
     */
    data class FlowchartTarget(val address: Long, val blockId: Int)

    val flowchartTargetBlock = MutableStateFlow<FlowchartTarget?>(null)

    /**
     * Callers the Flowchart entered the current function from, newest last. The
     * header shows a back arrow only while this is not empty, so the arrow never
     * promises a caller the view did not come from.
     */
    val flowchartNavHistory: StateFlow<List<FlowchartNavPoint>> =
        _flowchartNavHistory.asStateFlow()

    /**
     * Reads what is remembered from earlier runs. Called by the activity, not
     * from an `init` block: properties are set from top to bottom, and another
     * thread would find the later ones still null.
     */
    fun loadRemembered() {
        viewModelScope.launch(nativeDispatcher) { recentFiles.refresh() }
    }

    /**
     * A file another app handed us (`ACTION_VIEW` / `ACTION_SEND`). HomeScreen
     * consumes it when it is composed on the Files screen.
     */
    data class IncomingFile(val id: Long, val uri: Uri, val fallbackName: String)

    private val _incomingFile = MutableStateFlow<IncomingFile?>(null)
    val incomingFile: StateFlow<IncomingFile?> = _incomingFile.asStateFlow()
    private var nextIncomingId = 0L

    /**
     * Queue a URI from another app and bring the Files screen up so it can
     * import it. A newer share replaces an unprocessed one.
     */
    fun receiveIncomingFile(uri: Uri, fallbackName: String) {
        _incomingFile.value = IncomingFile(++nextIncomingId, uri, fallbackName)
        _currentScreen.value = Screen.Files
    }

    /** Drop [incoming] once it was imported, unless a newer file replaced it. */
    fun clearIncomingFile(incoming: IncomingFile) {
        _incomingFile.compareAndSet(incoming, null)
    }

    private val _bridge = MutableStateFlow<JNIBridge?>(null)
    val bridge: StateFlow<JNIBridge?> = _bridge.asStateFlow()

    private val analysisEngine = object : AnalysisEngine {
        override fun analyze(kind: String, args: String, token: Long): String {
            val bridge = _bridge.value
            return when {
                bridge != null -> bridge.analyze(kind, args, token)
                kind == "decode" -> JNIBridge.decodeText(args, token)
                else -> """{"error":"No library is open"}"""
            }
        }

        override suspend fun nop(addresses: List<Long>): List<Long> = nopFindings(addresses)
        override fun newToken(kind: String) = JNIBridge.createToken(kind)
        override fun cancel(token: Long) {
            JNIBridge.cancelToken(token)
        }
    }

    /** Listing, call graph, radar, clones, heatmap, deobfuscation and decoding. */
    val insights = Insights(scope = viewModelScope, engine = analysisEngine, io = nativeDispatcher)

    /** Flattened functions: finding them and making their jumps direct again. */
    val flattening = Flattening(
        scope = viewModelScope,
        engine = analysisEngine,
        patcher = planPatcher("flatten"),
        io = nativeDispatcher
    )

    /** Branches that always go one way: finding them and folding them. */
    val folding = BranchFolding(
        scope = viewModelScope,
        engine = analysisEngine,
        patcher = planPatcher("fold"),
        io = nativeDispatcher
    )

    /** Writes a plan's patches, journaled as [kind]. */
    private fun planPatcher(kind: String) = object : PlanPatcher {
        override suspend fun apply(patches: List<PlanPatch>) = applyPlan(patches, kind)
        override suspend fun takeBack(patches: List<PlanPatch>, depth: Int) = takeBackPlan(patches, depth)
    }

    /** One durable journal row, for the patch-history sheet. */
    data class JournalRow(
        val address: Long,
        val kind: String,
        val original: ByteArray,
        val patched: ByteArray,
        val created: Long
    )

    private val _journalRows = MutableStateFlow<List<JournalRow>>(emptyList())
    val journalRows: StateFlow<List<JournalRow>> = _journalRows.asStateFlow()

    // Deobfuscation toolkit: its two settings and the decryptor lab.
    private val deobfPrefs = appContext.getSharedPreferences("deobf_toolkit", Context.MODE_PRIVATE)
    private val _autoDeobfOnOpen = MutableStateFlow(deobfPrefs.getBoolean("auto_on_open", false))
    val autoDeobfOnOpen: StateFlow<Boolean> = _autoDeobfOnOpen.asStateFlow()
    private val _autoDeobfPatch = MutableStateFlow(deobfPrefs.getBoolean("auto_patch", false))
    val autoDeobfPatch: StateFlow<Boolean> = _autoDeobfPatch.asStateFlow()
    private val _decryptorRunning = MutableStateFlow(false)
    val decryptorRunning: StateFlow<Boolean> = _decryptorRunning.asStateFlow()
    private val _decryptorResult = MutableStateFlow<DecryptorRun?>(null)
    val decryptorResult: StateFlow<DecryptorRun?> = _decryptorResult.asStateFlow()

    fun setAutoDeobfOnOpen(enabled: Boolean) {
        deobfPrefs.edit { putBoolean("auto_on_open", enabled) }
        _autoDeobfOnOpen.value = enabled
        if (enabled && _bridge.value != null) runAutoDeobf()
    }

    fun setAutoDeobfPatch(enabled: Boolean) {
        deobfPrefs.edit { putBoolean("auto_patch", enabled) }
        _autoDeobfPatch.value = enabled
    }

    /** Scans the open library, patching what is safe when the setting says so. */
    fun runAutoDeobf() = insights.scanDeobf(_autoDeobfPatch.value)

    fun clearDecryptorResult() {
        _decryptorResult.value = null
    }

    /**
     * One-tap decryptor lab: run a detected function on [input] under Unicorn.
     * [mode] is `buffer` (input copied into a writable buffer passed as x0
     * with its length in x1, read back in place) or `stack` (C string at x0,
     * returns what the function yields in x0 or writes as a string). Never
     * writes to the file; the result lands in [decryptorResult].
     */
    fun tryDecryptor(candidate: DeobfCandidate, input: String, mode: String, hexInput: Boolean = false) {
        if (_decryptorRunning.value) return
        viewModelScope.launch {
            val b = _bridge.value ?: return@launch
            _decryptorRunning.value = true
            try {
                val run = withContext(nativeDispatcher) {
                    val bytes = (if (hexInput) parseHexBytes(input) else input.toByteArray(Charsets.UTF_8))
                    if (bytes == null || bytes.isEmpty()) {
                        return@withContext DecryptorRun(
                            candidate, input, mode, hexInput,
                            note = if (hexInput) "Enter non-empty hex bytes (e.g. 41 42 00)" else "Enter an input string",
                            failed = true
                        )
                    }
                    if (mode == "stack" && hexInput) {
                        return@withContext DecryptorRun(
                            candidate, input, mode, hexInput,
                            note = "Stack mode takes text input; switch Hex off or use Buffer mode",
                            failed = true
                        )
                    }
                    val argsJson = if (mode == "stack") {
                        "{\"stack_string\":${gson.toJson(input)},\"max_instructions\":400000,\"timeout_ms\":2500}"
                    } else {
                        val hex = bytes.joinToString("") { "%02x".format(it) }
                        "{\"input_bytes\":\"$hex\",\"output_len\":${bytes.size},\"args\":[${bytes.size}]," +
                            "\"max_instructions\":400000,\"timeout_ms\":2500}"
                    }
                    val rep = b.emulateFunction(candidate.address, argsJson)
                    if (rep.error != null) {
                        return@withContext DecryptorRun(
                            candidate, input, mode, hexInput,
                            note = rep.error, failed = true
                        )
                    }
                    val imports = rep.imports_called.map { "${it.name} ×${it.calls}" }
                    val warn = rep.warnings.take(2).joinToString("; ")
                    val baseNote = "return 0x%X · %s".format(rep.return_value, rep.stop_reason) +
                        (if (warn.isNotBlank()) " · $warn" else "")
                    if (mode == "stack") {
                        val outBytes = rep.output?.let(::parseHexBytes)
                        val text = rep.return_string?.takeIf { it.isNotBlank() }
                            ?: rep.strings.firstOrNull { it.isNotBlank() }
                            ?: outBytes?.let(::decodedBytesPreview)
                        DecryptorRun(
                            candidate, input, mode, hexInput,
                            outputText = text,
                            outputHex = outBytes?.takeIf { it.isNotEmpty() }?.joinToString("") { "%02x".format(it) },
                            note = baseNote + if (text == null) " · no string returned (try Buffer mode)" else "",
                            imports = imports,
                            failed = text == null
                        )
                    } else {
                        val out = rep.output?.let(::parseHexBytes)
                        val text = out?.let(::decodedBytesPreview)
                        val hex = out?.takeIf { it.isNotEmpty() }?.joinToString("") { "%02x".format(it) }
                        val same = out != null && out.contentEquals(bytes)
                        DecryptorRun(
                            candidate, input, mode, hexInput,
                            outputText = text,
                            outputHex = hex,
                            note = baseNote + when {
                                out == null -> " · no output read back"
                                same -> " · output equals input (not decrypted)"
                                else -> ""
                            },
                            imports = imports
                        )
                    }
                }
                // Not for a file opened while it ran.
                if (_bridge.value === b) _decryptorResult.value = run
            } finally {
                _decryptorRunning.value = false
            }
        }
    }

    /** NOPs for the deobfuscation findings: one reload for all of them. */
    private suspend fun nopFindings(addresses: List<Long>): List<Long> = withContext(nativeDispatcher) {
        val b = _bridge.value ?: return@withContext emptyList()
        val done = mutableListOf<Long>()
        val touched = mutableListOf<LongRange>()
        for (address in addresses) {
            val res = b.quickPatch(address, NOP_PATCH, false)
            if (!res.success) continue
            recordJournal(address, "quick", res.original_bytes.asBytes(), res.patched_bytes.asBytes())
            done += address
            touched += address until address + res.patched_bytes.size
        }
        if (done.isNotEmpty()) {
            _undoDepth.value = b.undoLen()
            refreshAfterPatch(touched)
        }
        done
    }

    /** All of a plan or nothing, each patch undone on its own. */
    private suspend fun applyPlan(patches: List<PlanPatch>, kind: String): Int = withContext(nativeDispatcher) {
        val b = checkNotNull(_bridge.value) { "No library is open" }
        val changes = patches.map {
            val before = checkNotNull(parseHexBytes(it.original)) { "The plan could not be read" }
            val after = checkNotNull(parseHexBytes(it.patched)) { "The plan could not be read" }
            Triple(cffAddress(it.address), before, after)
        }
        // The plan speaks of the bytes it saw.
        check(changes.all { (at, before, _) -> b.readBytes(at, before.size).contentEquals(before) }) {
            "The code changed since it was checked. Check the function again."
        }
        changes.forEachIndexed { written, (at, before, after) ->
            if (!b.patchBytes(at, after)) {
                repeat(written) { undoOne(b) }
                error("0x${at.toString(16)} could not be written; nothing was changed")
            }
            recordJournal(at, kind, before, after)
        }
        val depth = b.undoLen()
        _undoDepth.value = depth
        _hexBytes.value = b.readBytes(_hexStartAddress.value, 2048)
        refreshAfterPatch(changes.map { (at, _, after) -> at until at + after.size })
        depth
    }

    private suspend fun takeBackPlan(patches: List<PlanPatch>, depth: Int): Boolean =
        withContext(nativeDispatcher) {
            val b = _bridge.value ?: return@withContext false
            val newest = b.undoLen() == depth &&
                patches.all {
                    val after = parseHexBytes(it.patched) ?: return@withContext false
                    b.readBytes(cffAddress(it.address), after.size).contentEquals(after)
                }
            if (!newest) return@withContext false
            repeat(patches.size) { undoOne(b) }
            refreshJournal()
            _undoDepth.value = b.undoLen()
            _hexBytes.value = b.readBytes(_hexStartAddress.value, 2048)
            refreshAfterPatch(null)
            true
        }

    private suspend fun undoOne(b: JNIBridge) {
        val address = b.undoLast()
        if (address >= 0 && sessionKey.isNotEmpty()) store.removeLatestJournalAt(sessionKey, address)
    }

    /** Reload the durable patch journal of the open binary. */
    fun refreshJournal() {
        val key = sessionKey
        viewModelScope.launch(nativeDispatcher) {
            _journalRows.value = if (key.isEmpty()) {
                emptyList()
            } else {
                store.journal(key).map {
                    JournalRow(it.address, it.kind, it.original, it.patched, it.created)
                }
            }
        }
    }

    private val _currentScreen = MutableStateFlow<Screen>(Screen.Files)
    val currentScreen: StateFlow<Screen> = _currentScreen.asStateFlow()

    /** Files list filter: "all", "funcs" or "jni". Kept until another library opens. */
    val symbolFilter = MutableStateFlow("all")

    /** Address the IDA View should jump to when opened from another screen. */
    val idaJumpTarget = MutableStateFlow<Long?>(null)
    val codeSubTab = MutableStateFlow(0) // 0: Disasm, 1: Decompile, 2: Flowchart, 3: Hex View

    /** The second code view, beside or below the first; null for one view. */
    val secondCodeTab = MutableStateFlow<Int?>(null)

    /** Opens a second view of the function, or closes it. */
    fun toggleSecondView() = secondCodeTab.update { second ->
        if (second != null) {
            null
        } else if (codeSubTab.value == CODE_TAB_DISASM) {
            CODE_TAB_DECOMPILE
        } else {
            CODE_TAB_DISASM
        }
    }

    val analysisSubTab = MutableStateFlow(ANALYSIS_TAB_TOOLS)

    /** The Tools tab: which tool is asked for, and what they last found. */
    val tools = ToolShelf()

    // Plugins tab scroll position and expanded card live here, not in the screen:
    // jumping to a finding swaps PluginsScreen out of composition, which would
    // otherwise reset the list to the top on return.
    val pluginsListState = androidx.compose.foundation.lazy.LazyListState()
    val expandedPluginId = MutableStateFlow<String?>(null)

    /** Persisted across launches in a private SharedPreferences file. */
    private val prefs = app.getSharedPreferences("elftrace_prefs", Context.MODE_PRIVATE)

    // Theme, accent, font, text size and UI language, each persisted.
    val appearance = io.elftrace.app.ui.theme.AppearanceState.load(
        appContext,
        legacyDark = if (prefs.contains(KEY_DARK_MODE)) prefs.getBoolean(KEY_DARK_MODE, true) else null
    )

    /** What the theme in use resolves to; the system bars follow it. */
    val isDarkMode = MutableStateFlow(appearance.isDark(isSystemDark()))
    val customAppearance = io.elftrace.app.ui.theme.CustomAppearance.load(appContext)
    var language: io.elftrace.app.ui.theme.AppLanguage by
        androidx.compose.runtime.mutableStateOf(
            io.elftrace.app.ui.theme.AppLanguage.of(
                appContext.getSharedPreferences("appearance", Context.MODE_PRIVATE)
                    .getString("language", null)
            )
        )
        private set

    fun updateLanguage(value: io.elftrace.app.ui.theme.AppLanguage) {
        language = value
        appContext.getSharedPreferences("appearance", Context.MODE_PRIVATE)
            .edit { putString("language", value.tag) }
    }

    private var codeFontCache: Pair<String, androidx.compose.ui.text.font.FontFamily?>? = null

    /** The imported code font, read from its file once. */
    fun customCodeFontFamily(): androidx.compose.ui.text.font.FontFamily? {
        val path = customAppearance.fontPath ?: return null
        codeFontCache?.takeIf { it.first == path }?.let { return it.second }
        val family = io.elftrace.app.ui.theme.fileFontFamily(java.io.File(path))
        codeFontCache = path to family
        return family
    }

    fun importCodeFont(context: Context, uri: Uri, onError: (String) -> Unit) {
        viewModelScope.launch {
            try {
                val (font, name) = withContext(Dispatchers.IO) {
                    val name = InputCache.displayName(context, uri, "font.ttf")
                    val input = context.contentResolver.openInputStream(uri) ?: throw IOException("Cannot read the file")
                    val font = input.use { FontImport.copy(it, context.filesDir) }
                    // Android hands back the default face for a file it cannot read.
                    if (android.graphics.Typeface.createFromFile(font) == android.graphics.Typeface.DEFAULT) {
                        font.delete()
                        throw IOException("Android cannot read this font")
                    }
                    FontImport.keepOnly(context.filesDir, font)
                    font to name
                }
                customAppearance.setFont(font.absolutePath, name)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                onError(e.message ?: "Cannot read the font")
            }
        }
    }

    fun removeCodeFont() {
        customAppearance.setFont(null, null)
        viewModelScope.launch(Dispatchers.IO) { FontImport.keepOnly(appContext.filesDir, null) }
    }

    /** Takes the accent color from a picture. */
    fun pickAccentFromImage(context: Context, uri: Uri, onError: (String) -> Unit) {
        viewModelScope.launch {
            val color = withContext(Dispatchers.IO) {
                runCatching { ImageColor.average { context.contentResolver.openInputStream(uri) } }.getOrNull()
            }
            if (color == null) {
                onError("Cannot read that image")
            } else {
                customAppearance.setAccent(androidx.compose.ui.graphics.Color(ImageColor.legible(color)))
            }
        }
    }

    fun isSystemDark(): Boolean =
        (
            appContext.resources.configuration.uiMode and
                android.content.res.Configuration.UI_MODE_NIGHT_MASK
            ) ==
            android.content.res.Configuration.UI_MODE_NIGHT_YES

    val currentFileName = MutableStateFlow("")

    /** One-shot error when a binary fails to open, shown as a toast. */
    val openError = MutableStateFlow<String?>(null)

    private val _hexBytes = MutableStateFlow<ByteArray>(ByteArray(0))
    val hexBytes: StateFlow<ByteArray> = _hexBytes.asStateFlow()

    private val _hexStartAddress = MutableStateFlow(0L)
    val hexStartAddress: StateFlow<Long> = _hexStartAddress.asStateFlow()

    fun loadHexDump(address: Long, length: Int = 2048) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: return@launch
            val safeAddr = address.coerceAtLeast(0L)
            val alignedAddr = safeAddr - (safeAddr % 16)
            val bytes = b.readBytes(alignedAddr, length)
            _hexStartAddress.value = alignedAddr
            _hexBytes.value = bytes
        }
    }

    /** The Hex tab's Jump: load the window around [address] and move the list to it. */
    fun jumpHex(address: Long) {
        readingAt.value = address.coerceAtLeast(0L)
        loadHexDump(address)
    }

    fun patchHexBytes(address: Long, bytes: ByteArray, onComplete: (Boolean) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) { onComplete(false) }
                return@launch
            }
            val original = if (sessionKey.isNotEmpty()) {
                try { b.readBytes(address, bytes.size) } catch (_: Exception) { ByteArray(0) }
            } else {
                ByteArray(0)
            }
            val ok = b.patchBytes(address, bytes)
            if (ok) {
                _undoDepth.value = b.undoLen()
                recordJournal(address, "hex", original, bytes)
            }
            // Re-read the hex window regardless: on failure nothing changed, but
            // re-reading keeps the display consistent with the actual buffer.
            // The caller now sees the real success status. Only a written byte
            // range can change the listing, so the gate decides the rest.
            val alignedAddr = _hexStartAddress.value
            _hexBytes.value = b.readBytes(alignedAddr, 2048)
            launch(Dispatchers.Main) { onComplete(ok) }
            if (ok) refreshAfterPatch(listOf(address until address + bytes.size))
        }
    }

    /**
     * Result of an export operation.
     * [Public] — written into the shared Download/ collection.
     * [Failed] — could not write.
     */
    sealed class SaveOutcome {
        data class Public(val path: String) : SaveOutcome()
        object Failed : SaveOutcome()
    }

    fun savePatchedBinary(context: Context, onResult: (SaveOutcome) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) { onResult(SaveOutcome.Failed) }
                return@launch
            }
            val bytes = b.saveBinary()
            if (bytes.isEmpty()) {
                launch(Dispatchers.Main) { onResult(SaveOutcome.Failed) }
                return@launch
            }
            val origName = currentFileName.value.ifEmpty { "libtarget.so" }.removeSuffix(".so")
            val patchedFileName = "${origName}_patched.so"

            // Always export to the real public Download/ folder — no app-scoped
            // fallback and no runtime permission; see BinaryExport.
            val outcome: SaveOutcome = try {
                SaveOutcome.Public(BinaryExport.toDownloads(context, patchedFileName, bytes))
            } catch (_: Exception) {
                SaveOutcome.Failed
            }
            launch(Dispatchers.Main) { onResult(outcome) }
        }
    }

    /**
     * Names the methods of a Unity library from [path], a copy this deletes.
     * A script is kept for the next time the library opens; [onComplete] gets
     * the number of methods, -1 on failure, and whether they are kept.
     */
    fun resolveIl2CppMetadata(path: String, onComplete: (count: Int, kept: Boolean) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val file = File(path)
            var count = -1
            var kept = false
            try {
                val b = _bridge.value ?: return@launch
                count = if (path.endsWith(".json", ignoreCase = true)) {
                    b.loadScriptJson(path) // script.json: returns real count
                } else {
                    b.loadGlobalMetadata(path) // .dat: 0=validated, -1=error
                }
                if (count > 0) {
                    _elfInfo.value = b.getInfo()
                    kept = sessionKey.isNotEmpty() && keepScript(sessionKey, file)
                    recentFiles.refresh()
                }
            } finally {
                file.delete()
                launch(Dispatchers.Main) { onComplete(count, kept) }
            }
        }
    }

    private fun keepScript(key: String, file: File): Boolean = try {
        shelf.keepScript(key, file)
        true
    } catch (e: IOException) {
        Log.w("ELFTrace", "Il2Cpp script not kept", e)
        false
    }

    /**
     * Run one function on the Unicorn emulator (no file writes). `argsJson`
     * optionally carries `{"args":[...], "stack_string":"..."}`. Runs on the
     * native dispatcher; the report lands on the main thread.
     */
    fun emulateFunction(address: Long, argsJson: String, onResult: (EmulationReport) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value
            val report = if (b == null) {
                EmulationReport(error = "No file is open")
            } else {
                val token = JNIBridge.createToken("emulate")
                _emulationToken.value = token
                try {
                    b.emulateFunction(address, argsJson, token)
                } finally {
                    _emulationToken.value = null
                }
            }
            launch(Dispatchers.Main) { onResult(report) }
        }
    }

    fun cancelEmulation() {
        _emulationToken.value?.let { token -> JNIBridge.cancelToken(token) }
        _emulationToken.value = null
    }

    /** Static branch decisions from the function entry to [address]. */
    fun pathToOffset(address: Long, onResult: (PathToOffsetReport) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value
            val report = b?.pathToOffset(address)
                ?: PathToOffsetReport(error = "No file is open")
            launch(Dispatchers.Main) { onResult(report) }
        }
    }

    /** Set by a tap on the update notification; HomeScreen opens Settings at Updates. */
    val updatesRequested = MutableStateFlow(false)

    fun requestUpdates() {
        if (currentScreen.value != Screen.Files && currentScreen.value != Screen.Code) navigateTo(Screen.Files)
        updatesRequested.value = true
    }

    fun toggleTheme() {
        updateThemeMode(
            if (appearance.isDark(isSystemDark())) io.elftrace.app.ui.theme.ThemeMode.Light else appearance.darkChoice
        )
    }

    fun updateThemeMode(mode: io.elftrace.app.ui.theme.ThemeMode) {
        appearance.updateMode(mode)
        syncDarkMode(isSystemDark())
    }

    /** Also called when the system switches day or night under Auto. */
    fun syncDarkMode(systemDark: Boolean) {
        isDarkMode.value = appearance.isDark(systemDark)
    }

    private companion object {
        const val KEY_DARK_MODE = "dark_mode"
        const val MAX_BOOKMARKS = 50

        /** Callers kept for the Flowchart's ← button; deeper chains are rare. */
        const val MAX_FLOWCHART_NAV = 32

        /** Functions requested per page; the native side returns at most this many. */
        const val HERMES_FUNCTION_PAGE = 5000

        /** Strings requested for the patch sheet; the table is filtered natively. */
        const val HERMES_STRING_PAGE = 300

        /** Jumps kept for the Code back arrow, matching the ELF navigation stack. */
        const val HERMES_NAV_DEPTH = 64
    }

    private val _elfInfo = MutableStateFlow<ElfInfo?>(null)
    val elfInfo: StateFlow<ElfInfo?> = _elfInfo.asStateFlow()

    // / `RegisterNatives` rows of the open ELF: a Java `native` method name with
    // / its signature and the native address it runs at. Empty when there is no
    // / `JNI_OnLoad` table.
    private val _registerNatives = MutableStateFlow<List<RegisterNative>>(emptyList())
    val registerNatives: StateFlow<List<RegisterNative>> = _registerNatives.asStateFlow()

    private val _instructions = MutableStateFlow<List<Instruction>>(emptyList())
    val instructions: StateFlow<List<Instruction>> = _instructions.asStateFlow()

    // / Number of reversible patches recorded on the native side. Drives the
    // / Undo button's enabled state. Refreshed after every patch/undo.
    private val _undoDepth = MutableStateFlow(0)
    val undoDepth: StateFlow<Int> = _undoDepth.asStateFlow()

    private val _decompileText = MutableStateFlow("")
    val decompileText: StateFlow<String> = _decompileText.asStateFlow()

    private val _flowchartText = MutableStateFlow("")
    val flowchartText: StateFlow<String> = _flowchartText.asStateFlow()

    // / Bumped whenever the loaded code changes. The C text and flowchart are
    // / built lazily and compare their own build against this.
    private val _codeRevision = MutableStateFlow(0L)
    val codeRevision: StateFlow<Long> = _codeRevision.asStateFlow()

    // / Address and revision the published C text / flowchart were built for.
    private var decompileBuiltFor: Pair<Long, Long>? = null
    private var flowchartBuiltFor: Pair<Long, Long>? = null

    // / True while the on-demand decompile is running, so the tab can say so
    // / instead of showing an empty panel.
    private val _decompilePending = MutableStateFlow(false)
    val decompilePending: StateFlow<Boolean> = _decompilePending.asStateFlow()

    // / Token for the decompile call that is running right now, or null. The
    // / screen cancels it with [cancelDecompile].
    private val _decompileToken = MutableStateFlow<Long?>(null)
    val decompileToken: StateFlow<Long?> = _decompileToken.asStateFlow()

    fun cancelDecompile() {
        _decompileToken.value?.let { token ->
            JNIBridge.cancelToken(token)
        }
        _decompileToken.value = null
    }

    // / Token for the emulation call that is running right now, or null. The
    // / screen cancels it with [cancelEmulation].
    private val _emulationToken = MutableStateFlow<Long?>(null)
    val emulationToken: StateFlow<Long?> = _emulationToken.asStateFlow()

    // / Bytes covered by the 256 instructions `disassemble` returns.
    private val listingBytes = 256L * 4

    // / The text belongs to a function that is being replaced: never reuse it.
    private fun invalidateLazyViews() {
        decompileBuiltFor = null
        flowchartBuiltFor = null
    }

    // / The bytes behind the listing, C text and flowchart changed. Decompiling
    // / is the expensive part of a patch (hundreds of milliseconds on a big
    // / library, seconds on a phone), so it is not redone here: the screen that
    // / shows it asks for a rebuild through [requestDecompile] / [requestFlowchart].
    private fun markCodeChanged() {
        _codeRevision.value += 1
    }

    // / Build the C text for the function on screen when it is missing or stale.
    // / Cheap to call: it only starts work when the revision moved.
    fun requestDecompile() {
        val addr = _currentAddress.value
        if (addr == 0L) return
        val want = addr to _codeRevision.value
        if (decompileBuiltFor == want) return
        // The in-house decompiler is the preview: show it before the (much
        // slower) Ghidra run, so the user never stares at an empty panel.
        val preview = viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: return@launch
            if (_decompileText.value.isBlank() && _currentAddress.value == addr) {
                inHouseText(b, addr)?.let { _decompileText.value = it }
            }
        }
        viewModelScope.launch(nativeDispatcher) {
            preview.join()
            if (decompileBuiltFor == want) return@launch
            val b = _bridge.value ?: return@launch
            // Only now: a token no call runs under would never be released.
            val token = JNIBridge.createToken("decompile")
            _decompileToken.value = token
            _decompilePending.value = true
            val text: String? = try {
                b.decompile(addr, token)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // Without this the panel spins forever, and because the stale
                // build was invalidated the previous function's text would be
                // what the new one's header shows.
                null
            } finally {
                _decompilePending.value = false
                _decompileToken.value = null
            }
            if (_currentAddress.value != addr) return@launch
            decompileBuiltFor = want
            // If the Ghidra run was canceled, keep the in-house preview rather
            // than replacing it with a failure message.
            if (text.isNullOrBlank()) {
                if (_decompileText.value.isBlank()) {
                    _decompileText.value = inHouseText(b, addr)
                        ?: "// Decompilation failed for this function."
                }
            } else {
                _decompileText.value = text
            }
        }
    }

    // / The in-house listing, used when the Ghidra backend has nothing to show.
    // / Only a fallback: painting it while the backend runs makes the panel show
    // / one decompiler's output and then swap it for the other's.
    private fun inHouseText(b: JNIBridge, addr: Long): String? = try {
        b.decompileInHouse(addr).takeIf { it.isNotBlank() }
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        null
    }

    // / Build the flowchart for the function on screen when it is missing or stale.
    fun requestFlowchart() {
        val addr = _currentAddress.value
        if (addr == 0L) return
        val want = addr to _codeRevision.value
        // A blank text is never treated as "already built": that is how the tab
        // ended up an empty card until it was re-entered.
        if (flowchartBuiltFor == want && _flowchartText.value.isNotBlank()) return
        viewModelScope.launch(nativeDispatcher) {
            if (flowchartBuiltFor == want && _flowchartText.value.isNotBlank()) return@launch
            val b = _bridge.value ?: return@launch
            val text: String? = try {
                b.getFlowchartText(addr)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                null
            }
            if (_currentAddress.value != addr) return@launch
            flowchartBuiltFor = want
            _flowchartText.value = text?.takeIf { it.isNotBlank() }
                ?: "Control Flow Graph unavailable for this function."
        }
    }

    // / Re-read the listing after a patch, unless the changed bytes lie outside
    // / everything the views were built from: a plugin patch in another function
    // / used to cost a re-disassembly and a full decompile for nothing.
    // / [touched] is null when the changed range is unknown, which always refreshes.
    private suspend fun refreshAfterPatch(touched: List<LongRange>?) {
        withContext(Dispatchers.Main) {
            byteSearch.again()
            securityCheck.clear()
            insights.codeChanged()
        }
        val addr = _currentAddress.value
        if (addr == 0L) return
        if (touched != null && touched.none { touchesFunction(addr, it) }) return
        val b = _bridge.value ?: return
        _instructions.value = b.disassemble(addr, 256)
        markCodeChanged()
        // The flowchart is text built once per revision. Rebuild it when it has
        // been built before, so a patched instruction shows in its block without
        // the user leaving the tab or tapping refresh.
        if (_flowchartText.value.isNotBlank()) requestFlowchart()
    }

    // / True when bytes in [touched] can change what the screens show for the
    // / function at [addr]: its listing window, or the symbol's own extent (its
    // / size, otherwise up to the next symbol). Unknown extent refreshes.
    private fun touchesFunction(addr: Long, touched: LongRange): Boolean {
        val windowEnd = addr + listingBytes
        if (touched.first < windowEnd && touched.last >= addr) return true
        val syms = _elfInfo.value?.syms ?: return true
        val size = syms.filter { it.value == addr }.maxOfOrNull { it.size } ?: 0L
        val end = if (size > 0) {
            addr + size
        } else {
            val next = syms.asSequence().map { it.value }.filter { it > addr }.minOrNull()
                ?: return true
            maxOf(next, windowEnd)
        }
        return touched.first < end && touched.last >= addr
    }

    private val _stringsList = MutableStateFlow<List<StringItem>>(emptyList())
    val stringsList: StateFlow<List<StringItem>> = _stringsList.asStateFlow()

    private val _currentAddress = MutableStateFlow<Long>(0)
    val currentAddress: StateFlow<Long> = _currentAddress.asStateFlow()

    private val _selectedSymbolName = MutableStateFlow("")
    val selectedSymbolName: StateFlow<String> = _selectedSymbolName.asStateFlow()

    /** A jump to [screen]; Back returns to where it was made. */
    fun navigateTo(screen: Screen) {
        if (screen == _currentScreen.value) return
        trail.leave(here())
        _currentScreen.value = screen
    }

    /** The user picked [screen] in the navigation. */
    fun chooseScreen(screen: Screen) {
        if (screen == _currentScreen.value) return
        trail.choose(here(), screen)
        _currentScreen.value = screen
    }

    /**
     * System back, once no sheet is open: the place before this one, then
     * Files. False on Files, where it leaves the app.
     */
    fun systemBack(): Boolean {
        if (_currentScreen.value == Screen.Files && !codeBeside) return false
        val place = trail.back(here())
        if (place != null) {
            show(place)
            return true
        }
        if (_currentScreen.value == Screen.Files) return false
        _currentScreen.value = Screen.Files
        return true
    }

    /** Opens a place of the history as a new step. */
    fun openPlace(place: Place) {
        trail.leave(here())
        show(place.copy(screen = if (codeBeside) _currentScreen.value else Screen.Code, codeTab = codeSubTab.value))
    }

    private fun show(place: Place) {
        val function = place.bundleFunction
        val moved = !place.sameCode(here())
        _currentScreen.value = place.screen
        codeSubTab.value = place.codeTab
        analysisSubTab.value = place.analysisTab
        when {
            !place.hasCode || !moved -> Unit
            function != null -> selectHermesFunction(function, place.name, place.address)
            else -> {
                selectFunction(place.address, place.name, pushHistory = false)
                syncFlowchartHistoryAfterBack(place.address)
                readingAt.value = place.row
            }
        }
    }

    /** Set by the shell while a wide window shows the code next to the lists. */
    @Volatile
    var codeBeside = false

    /** After a jump: bring the code into view, which it already is beside a list. */
    fun showCode() {
        if (!codeBeside) navigateTo(Screen.Code)
    }

    val keyCommands = KeyCommands()

    /** Carries out a keyboard shortcut; false where it has no meaning. */
    fun onShortcut(shortcut: Shortcut): Boolean {
        val open = when {
            _bridge.value != null -> OpenKind.Elf
            hermesSummary.value != null -> OpenKind.Bundle
            else -> OpenKind.None
        }
        val route = routeShortcut(
            shortcut, currentScreen.value, codeSubTab.value, analysisSubTab.value, open, codeBeside
        ) ?: return false
        if (shortcut == Shortcut.Bookmark) toggleFunctionBookmark()
        route.codeTab?.let { codeSubTab.value = it }
        route.screen?.let(::navigateTo)
        route.command?.let(keyCommands::send)
        return true
    }

    /** One step back through the visited functions; false at the start. */
    fun stepBack(): Boolean = goBack()

    override fun onCleared() {
        // Release the native ElfContext deterministically instead of waiting
        // for the GC. This is queued on the native dispatcher so it cannot free
        // the context underneath a JNI call that is still running (canceling
        // viewModelScope does not interrupt one already executing).
        val bridge = _bridge.value
        _bridge.value = null
        val hermes = hermesBridge
        hermesBridge = null
        packageBrowser.reset()
        codeExporter.close()
        codeSearch.close()
        crashReader.reset()
        instructionEditor.reset()
        stringEditor.close()
        functionIdentifier.close()
        insights.close()
        flattening.close()
        folding.close()
        tools.clear()
        byteSearch.close()
        securityCheck.clear()
        clearBuildDiff()
        try { JNIBridge.setCurrentFile(null) } catch (_: Throwable) {}
        val store = this.store
        teardownScope.launch {
            try {
                bridge?.close()
            } catch (_: Throwable) {
            }
            try { hermes?.close() } catch (_: Throwable) {}
            try { store.close() } catch (_: Throwable) {}
        }
    }

    fun loadElf(path: String, fileName: String = "", knownKey: String? = null, origin: PackageOrigin? = null) {
        viewModelScope.launch(nativeDispatcher) { openElf(path, fileName, knownKey, origin) }
    }

    /** The package the open document was taken from, while that is known. */
    private val _origin = MutableStateFlow<PackageOrigin?>(null)
    val origin: StateFlow<PackageOrigin?> = _origin.asStateFlow()

    /** The sheet that puts the open document back into its package. */
    val rebuilder = ApkRebuilder(
        scope = viewModelScope,
        engine = object : RebuildEngine {
            private val installs = PackageInstall(app)
            private val folder = File(app.cacheDir, "rebuilt")

            override suspend fun manifestPreview(
                source: ApkSource, edits: ManifestEdits, token: Long
            ): ManifestDiff = withContext(Dispatchers.IO) {
                val apks = materializeApk(source).map(::File)
                if (apks.isEmpty()) throw IOException("Could not read ${source.label}")
                val unpackDir = File(app.cacheDir, "manifest-unpack-$token")
                try {
                    val parts = ApkBuilder.prepareManifestParts(apks, unpackDir)
                    ApkBuilder.manifestPreview(parts, edits, token)
                } finally {
                    unpackDir.deleteRecursively()
                }
            }

            override fun newManifestToken(): Long = JNIBridge.createToken("manifest")

            override fun cancelManifestToken(token: Long) {
                JNIBridge.cancelToken(token)
            }

            override suspend fun build(
                origin: PackageOrigin, manifestEdits: ManifestEdits, progress: (String) -> Unit, check: () -> Unit
            ): RebuiltPackage {
                val apks = materializeApk(origin.source).map(::File)
                val changes = mutableListOf<Pair<PackageMember, ByteArray>>()
                val manifestAdditions = mutableListOf<Pair<PackageMember, ByteArray>>()
                if (origin.member.isNotEmpty()) {
                    val bytes = withContext(nativeDispatcher) {
                        // The question was about this document; another may be open by now.
                        if (_origin.value?.copy(dexEdits = emptyList()) != origin.copy(dexEdits = emptyList())) {
                            throw IOException("The file is no longer open")
                        }
                        _bridge.value?.saveBinary() ?: hermesBridge?.export() ?: ByteArray(0)
                    }
                    if (bytes.isEmpty()) throw IOException("The open file could not be read")
                    val apk = currentPath(origin.apk, apks.map { it.path }) ?: throw IOException("The package is no longer readable")
                    changes += PackageMember(apk, origin.member) to bytes
                }
                if (origin.dexEdits.isNotEmpty()) {
                    progress("Changing the code")
                    if (packageBrowser.sourceKey != origin.source.key) throw IOException("Another package is open now")
                    val dexFolder = File(app.cacheDir, "rebuilt-dex")
                    dexFolder.deleteRecursively()
                    dexFolder.mkdirs()
                    try {
                        val written = packageBrowser.writeEdits(dexFolder.path, origin.dexEdits)
                        written.replaced.forEach { (dex, path) ->
                            check()
                            changes += dexMember(dex, apks) to File(path).readBytes()
                        }
                        written.added.forEach { (dex, path) ->
                            check()
                            manifestAdditions += dexMember(dex, apks) to File(path).readBytes()
                        }
                    } finally {
                        dexFolder.deleteRecursively()
                    }
                }
                if (!manifestEdits.isEmpty) {
                    check()
                    progress("Changing the manifest")
                    val token = JNIBridge.createToken("manifest")
                    val workDir = File(app.cacheDir, "manifest-apply-$token")
                    val unpackDir = File(app.cacheDir, "manifest-unpack-$token")
                    // Stops the native planner too if the build coroutine is canceled.
                    val cancellation = kotlin.coroutines.coroutineContext[Job]?.invokeOnCompletion {
                        JNIBridge.cancelToken(token)
                    }
                    try {
                        val parts = ApkBuilder.prepareManifestParts(apks, unpackDir, check)
                        val applied = ApkBuilder.manifestChanges(parts, manifestEdits, workDir, token)
                        check()
                        changes += applied.changes
                        manifestAdditions += applied.additions
                    } finally {
                        cancellation?.dispose()
                        workDir.deleteRecursively()
                        unpackDir.deleteRecursively()
                    }
                }
                if (changes.isEmpty() && manifestAdditions.isEmpty() && !origin.needsSigning) {
                    throw IOException("There are no changes to rebuild")
                }
                return ApkBuilder.build(apks, changes, RebuildKey.get(), folder, progress, check, manifestAdditions)
            }

            override fun existing(rebuilt: RebuiltPackage) =
                installs.existing(rebuilt.packageName, RebuildKey.get().certificate)

            override fun save(rebuilt: RebuiltPackage, label: String): String {
                val name = safeFilePart(rebuilt.packageName) + "_rebuilt"
                rebuilt.files.singleOrNull()?.let { return BinaryExport.toDownloads(app, "$name.apk", it) }
                val bundle = File(folder, "$name.apks")
                ZipOutputStream(bundle.outputStream().buffered()).use { zip ->
                    zip.setLevel(0)
                    rebuilt.files.forEach { file ->
                        zip.putNextEntry(ZipEntry(file.name))
                        file.inputStream().use { it.copyTo(zip) }
                    }
                }
                return try {
                    BinaryExport.toDownloads(app, bundle.name, bundle)
                } finally {
                    bundle.delete()
                }
            }

            override suspend fun install(rebuilt: RebuiltPackage) = installs.install(rebuilt)
            override fun askToUninstall(packageName: String) = installs.askToUninstall(packageName)
            override fun discard() {
                folder.deleteRecursively()
            }
        },
        io = Dispatchers.IO
    )

    /** Opens Rebuild App for the package on screen with its code and manifest changes. */
    fun rebuildPackage() {
        val source = _apkSource.value ?: return
        val shown = packageBrowser.state.value
        val verdict = shown.overview.value?.signing?.verdict
        rebuilder.show(
            PackageOrigin(
                source, apk = null, member = "", dexEdits = shown.edits,
                needsSigning = verdict == "unsigned" || verdict == "unverified"
            )
        )
    }

    /** The file behind the open document, for sharing it with another app. */
    fun currentDocumentPath(): String? = _bridge.value?.path ?: hermesPath

    /** What the sheets show is about the previous document. Runs on the main thread. */
    private fun closeDocumentSheets() {
        codeExporter.close()
        codeSearch.close()
        crashReader.reset()
        instructionEditor.reset()
        stringEditor.close()
        functionIdentifier.close()
        insights.close()
        flattening.close()
        folding.close()
        tools.clear()
        byteSearch.close()
        securityCheck.clear()
    }

    /**
     * The work behind [loadElf], suspended on the native thread so callers that
     * need the bridge afterwards (a Native Links row) can run in sequence.
     * Returns false when the file is not a readable ELF; the reason is already
     * in [openError] for the UI.
     */
    private suspend fun openElf(
        path: String, fileName: String, knownKey: String?, origin: PackageOrigin? = null
    ): Boolean {
        val name = fileName.ifEmpty { File(path).name }
        // Open first: when it fails, the document on screen stays as it is.
        val newBridge = JNIBridge.open(path) ?: run {
            openError.value = "Could not open $name — unsupported format or not enough memory"
            return false
        }
        // One document at a time: an ELF replaces an open bundle.
        val hb = hermesBridge
        hermesBridge = null
        hermesPath = null
        try { hb?.close() } catch (_: Throwable) {}
        _hermesSummary.value = null
        _hermesFunctions.value = emptyList()
        _hermesFunctionTotal.value = 0
        _hermesSelected.value = null
        _hermesDisasm.value = null
        _hermesJs.value = null
        _hermesHex.value = null
        clearHermesStringXrefs()
        clearHermesCalls()

        _decryptorResult.value = null
        currentFileName.value = name
        _origin.value = origin
        symbolFilter.value = "all"
        // Addresses found in the previous library mean nothing in this one.
        withContext(Dispatchers.Main) { closeDocumentSheets() }
        _stringXrefs.value = emptyList()
        clearBuildDiff()
        // We are already on the single native thread, so no lock is needed.
        // Close the previous bridge before swapping it out.
        val old = _bridge.value
        _bridge.value = newBridge
        try { old?.close() } catch (_: Throwable) {}
        // Let the MCP server answer "what is open?" and accept calls without a path.
        try {
            JNIBridge.setCurrentFile(path, currentFileName.value)
        } catch (_: Throwable) {
        }
        val b = newBridge

        // A library opened from its package leads back to the package.
        trail.newFile(Place(Screen.Files).takeIf { packageBrowser.state.value.open })

        // Drop reports from the previous binary so the Plugins tab starts
        // clean instead of showing stale findings until the next run.
        _plugins.value = _plugins.value.map { it.copy(lastReport = null) }

        // Key the workspace by content, not by path: the picker copies every
        // file to the same cache path, so a path key would mix binaries.
        sessionKey = knownKey ?: try {
            WorkspaceStore.fileKey(File(path))
        } catch (_: Exception) {
            ""
        }

        // Restore this binary's workspace. The names of a Unity script first,
        // so the user's own replace them, then the patch journal: replaying
        // through the normal native path keeps undo and the views consistent
        // with what the user left behind.
        if (sessionKey.isNotEmpty()) {
            shelf.script(sessionKey)?.let { script ->
                if (b.loadScriptJson(script.path) <= 0) {
                    openError.value = "The Il2Cpp names could not be read. Load the script.json again."
                }
            }
            b.renameFunctions(store.renames(sessionKey).map { it.address to it.name })
            store.variables(sessionKey).takeIf { it.isNotEmpty() }?.let { b.setVariables(it) }
            for (j in store.journal(sessionKey)) {
                if (j.patched.isNotEmpty()) b.patchBytes(j.address, j.patched)
            }
        }
        _undoDepth.value = b.undoLen()
        refreshJournal()

        val info = b.getInfo()
        _elfInfo.value = info
        _bookmarks.value = if (sessionKey.isNotEmpty()) store.bookmarks(sessionKey) else emptyList()
        _variables.value = if (sessionKey.isNotEmpty()) store.variables(sessionKey) else emptyList()
        emulationRuns.reload()

        val previous = if (sessionKey.isNotEmpty()) {
            store.session(sessionKey)
        } else {
            null
        }
        hermesKey = ""
        hermesEdits.close()
        _hermesEditCount.value = hermesEdits.count
        if (sessionKey.isNotEmpty()) {
            store.touchSession(sessionKey, path, currentFileName.value, KIND_ELF, File(path).length(), shelf.scriptKeys())
        }
        recentFiles.refresh()
        carryOver.suggest()

        // The symbol table often starts with undefined imports (address 0, e.g.
        // strchr): start at the first symbol the library defines.
        val firstSym = info.syms.firstOrNull { it.value != 0L }
        val restored = previous?.takeIf { it.lastAddress != 0L }
        val firstAddr = restored?.lastAddress ?: firstSym?.value ?: info.entry
        val firstName = restored?.lastName?.takeIf { it.isNotEmpty() }
            ?: firstSym?.displayName ?: "entry"
        selectFunction(firstAddr, firstName, pushHistory = false)
        finishResuming(sessionKey)
        _stringsList.value = b.getStrings()
        _registerNatives.value = b.registerNatives()
        if (_autoDeobfOnOpen.value) viewModelScope.launch { runAutoDeobf() }
        // After the first screen's work, which is already queued: the first
        // question about callers then needs no pass over the code.
        viewModelScope.launch(nativeDispatcher) { if (_bridge.value === b) b.prepareXrefs() }
        return true
    }

    // Native links: an APK's Java `native` methods and their .so code.
    private val _apkSource = MutableStateFlow<ApkSource?>(null)
    val apkSource: StateFlow<ApkSource?> = _apkSource.asStateFlow()

    private val _nativeLinks = MutableStateFlow<NativeLinksReport?>(null)
    val nativeLinks: StateFlow<NativeLinksReport?> = _nativeLinks.asStateFlow()

    private val _nativeLinksLoading = MutableStateFlow(false)
    val nativeLinksLoading: StateFlow<Boolean> = _nativeLinksLoading.asStateFlow()

    private val _nativeLinksError = MutableStateFlow<String?>(null)
    val nativeLinksError: StateFlow<String?> = _nativeLinksError.asStateFlow()

    /** Row key while its library is being extracted and opened. */
    private val _nativeLinkOpening = MutableStateFlow<String?>(null)
    val nativeLinkOpening: StateFlow<String?> = _nativeLinkOpening.asStateFlow()

    /** Bumped once a row lands in Disasm; the sheet closes on the change. */
    private val _nativeLinkJump = MutableStateFlow(0)
    val nativeLinkJump: StateFlow<Int> = _nativeLinkJump.asStateFlow()

    /** The scan for the package on screen; a new package or scan cancels it. */
    private var nativeLinksJob: Job? = null

    fun setApkSource(source: ApkSource?) {
        if (source?.key == _apkSource.value?.key) return
        nativeLinksJob?.cancel()
        nativeLinksJob = null
        _apkSource.value = source
        _nativeLinks.value = null
        _nativeLinksError.value = null
        _nativeLinksLoading.value = false
        packageBrowser.setSource(source)
    }

    /** The package screen: its overview, classes, strings and references. */
    val packageBrowser: PackageBrowser = PackageBrowser(
        viewModelScope, NativePackageEngine, Dispatchers.IO,
        kept = DexEdits(store), editsSaved = { recentFiles.refresh() }, paths = ::materializeApk
    )

    /** The export sheet of the Code tab. */
    val codeExporter = CodeExporter(
        scope = viewModelScope,
        engine = NativeCodeExportEngine,
        io = Dispatchers.IO,
        openSession = {
            withContext(nativeDispatcher) {
                val copied = _bridge.value?.exportOpen() ?: hermesBridge?.exportOpen()
                NativeCodeExportEngine.session(copied ?: throw CodeExportException("No file is open"))
            }
        },
        cacheDir = File(app.cacheDir, "code-export"),
        publish = { file, name -> BinaryExport.toDownloads(app, name, file) }
    )

    /** The emulator runs kept for the open library. */
    val emulationRuns = EmulationRuns(
        object : EmulationRuns.RunStore {
            override suspend fun save(function: Long, form: String, report: String) =
                sessionKey.takeIf { it.isNotEmpty() }?.let { store.saveRun(it, function, form, report) }

            override suspend fun load() = sessionKey.takeIf { it.isNotEmpty() }?.let { store.runs(it) }.orEmpty()

            override suspend fun remove(id: Long) = store.removeRun(id)
        }
    )

    /** Keeps a finished run with its function, to run again and compare. */
    fun keepRun(function: Long, form: EmulationForm, withObject: Boolean, report: EmulationReport) {
        viewModelScope.launch(nativeDispatcher) { emulationRuns.keep(function, form, withObject, report) }
    }

    fun removeRun(run: SavedRun) {
        viewModelScope.launch(nativeDispatcher) { emulationRuns.remove(run) }
    }

    /** The Emulate pane's Crash report dialog. */
    val crashReader = CrashReader(
        scope = viewModelScope,
        engine = object : CrashEngine {
            override fun read(text: String) =
                _bridge.value?.readCrash(text, currentFileName.value) ?: CrashReport(error = "No library is open")

            override fun path(address: Long) =
                _bridge.value?.pathToOffset(address) ?: PathToOffsetReport(error = "No library is open")
        },
        io = nativeDispatcher
    )

    /** Reads a crash report the user picked; a report is text and at most a few MB. */
    fun readCrashFile(uri: Uri) {
        viewModelScope.launch {
            val text = withContext(Dispatchers.IO) {
                runCatching {
                    appContext.contentResolver.openInputStream(uri)?.use { input ->
                        val bytes = input.readAtMost(CRASH_FILE_LIMIT + 1)
                        if (bytes.size > CRASH_FILE_LIMIT) null else bytes.toString(Charsets.UTF_8)
                    }
                }.getOrNull()
            }
            if (text == null) {
                Messages.show("The file could not be read, or is over 4 MB")
            } else {
                crashReader.read(text)
            }
        }
    }

    /** A frame of the crash, or a branch on its path: the instruction in the disassembly. */
    fun openCrashPlace(address: Long, name: String?) {
        crashReader.hide()
        selectFunction(address, name ?: "sub_%08X".format(address))
        codeSubTab.value = CODE_TAB_DISASM
        navigateTo(Screen.Code)
    }

    /** The Analysis screen's search through every function. */
    val codeSearch = CodeSearch(
        scope = viewModelScope,
        engine = NativeCodeSearchEngine,
        io = Dispatchers.IO,
        openSession = {
            withContext(nativeDispatcher) {
                val copied = _bridge.value?.exportOpen() ?: throw CodeSearchException("No library is open")
                NativeCodeExportEngine.session(copied)
            }
        }
    )

    /** A search result: its instruction in the disassembly, or its function's code. */
    fun openSearchHit(hit: CodeHit, kind: SearchKind) {
        if (kind == SearchKind.Text) {
            selectFunction(hit.function, hit.name)
            codeSubTab.value = CODE_TAB_DECOMPILE
        } else {
            selectFunction(hit.address, hit.name)
            codeSubTab.value = CODE_TAB_DISASM
        }
        showCode()
    }

    /** The Assemble dialog and the patch choices of the instruction sheet. */
    val instructionEditor = InstructionEditor(
        scope = viewModelScope,
        engine = object : AssemblyEngine {
            override fun preview(address: Long, text: String) =
                _bridge.value?.previewPatch(address, text) ?: PatchPreview(error = "No library is open")

            override fun ideas(address: Long) = _bridge.value?.patchIdeas(address).orEmpty()
        },
        io = nativeDispatcher
    )

    /** The text of a bundle string that is being edited, and what it would change. */
    val stringEditor = HermesStringEditor(
        scope = viewModelScope,
        engine = object : StringPreviewEngine {
            override fun preview(id: Int, text: String, token: Long) =
                hermesBridge?.previewString(id, text, token)
                    ?: HermesStringPreview(error = "No Hermes bundle is open")

            override fun newToken() = JNIBridge.createToken("hbc_patch_string")
            override fun cancel(token: Long) {
                JNIBridge.cancelToken(token)
            }
        },
        io = nativeDispatcher
    )

    /** The Security tab. */
    val securityCheck = SecurityCheck(
        scope = viewModelScope,
        engine = object : SecurityEngine {
            override fun check(token: Long) =
                _bridge.value?.security(token) ?: SecurityReport(error = "No library is open")

            override fun newToken() = JNIBridge.createToken("security_scan")
            override fun cancel(token: Long) {
                JNIBridge.cancelToken(token)
            }
        },
        io = nativeDispatcher
    )

    /** The Hex tab's search. */
    val byteSearch = ByteSearch(
        scope = viewModelScope,
        engine = object : ByteSearchEngine {
            override fun find(query: String, text: Boolean, limit: Int, token: Long) =
                _bridge.value?.findBytes(query, text, limit, token) ?: ByteMatches(error = "No library is open")

            override fun newToken() = JNIBridge.createToken("find_pattern")
            override fun cancel(token: Long) {
                JNIBridge.cancelToken(token)
            }

            override fun show(address: Long) {
                val start = _hexStartAddress.value
                if (address !in start until start + _hexBytes.value.size) loadHexDump(address)
            }
        },
        io = nativeDispatcher
    )

    /** Library functions found in a stripped file, before they are named. */
    val functionIdentifier = FunctionIdentifier(
        scope = viewModelScope,
        engine = object : IdentifyEngine {
            override fun search(token: Long, picked: PickedSignatures?) =
                _bridge.value?.identifyFunctions(token, picked?.text.orEmpty(), picked?.name.orEmpty())
                    ?: IdentifyReport(error = "No library is open")

            override suspend fun name(matches: List<IdentifyMatch>): Boolean {
                val bridge = _bridge.value ?: return false
                val names = matches.map { it.address to it.to }
                if (!bridge.renameFunctions(names)) return false
                _elfInfo.value = bridge.getInfo()
                matches.firstOrNull { it.address == _currentAddress.value }
                    ?.let { _selectedSymbolName.value = it.shown }
                if (sessionKey.isNotEmpty()) store.saveRenames(sessionKey, names)
                refreshAfterPatch(null)
                return true
            }

            override fun newToken() = JNIBridge.createToken("identify_functions")
            override fun cancel(token: Long) {
                JNIBridge.cancelToken(token)
            }
        },
        io = nativeDispatcher
    )

    fun showCodeExport() {
        _hermesSelected.value?.let { function ->
            codeExporter.show(
                address = function.id.toLong(),
                functionName = function.name.ifBlank { "fn_${function.id}" },
                libraryName = _hermesSummary.value?.file.orEmpty().ifEmpty { currentFileName.value },
                bundle = true
            )
            return
        }
        val address = _currentAddress.value
        codeExporter.show(
            address = address,
            functionName = _selectedSymbolName.value.ifEmpty { "sub_%08X".format(address) },
            libraryName = currentFileName.value
        )
    }

    /**
     * Opens the code behind a Java `native` method in Disasm, scanning the
     * package's libraries first when that has not happened yet.
     */
    fun openNativeMethod(descriptor: String, name: String, signature: String) {
        val source = _apkSource.value ?: return
        val className = descriptor.removePrefix("L").removeSuffix(";")
        val asked = packageBrowser.state.value.place
        viewModelScope.launch {
            if (_nativeLinks.value == null) {
                if (nativeLinksJob?.isActive != true) loadNativeLinks()
                _nativeLinkOpening.value = NATIVE_LOOKUP
                nativeLinksJob?.join()
                _nativeLinkOpening.value = null
            }
            // The scan was for another package, or the user went elsewhere.
            val now = packageBrowser.state.value
            if (_apkSource.value?.key != source.key || !now.open || now.place != asked) return@launch
            val report = _nativeLinks.value
            if (report == null) {
                openError.value = _nativeLinksError.value ?: "Could not read the native libraries"
                return@launch
            }
            val row = nativeImplementation(report.links, className, name, signature)
            if (row == null) {
                openError.value = "No library in this package implements $name"
            } else {
                openNativeLink(row)
            }
        }
    }

    /** Opens a library or Hermes bundle listed on the package screen. */
    fun openPackageEntry(apkPath: String?, entryName: String, onDone: () -> Unit = {}) {
        val source = _apkSource.value ?: return onDone()
        val origin = PackageOrigin(source, apkPath, entryName)
        val name = entryName.substringAfterLast('/')
        viewModelScope.launch(nativeDispatcher) {
            _nativeLinkOpening.value = entryName
            try {
                val abi = entryName.substringBeforeLast('/').substringAfterLast('/')
                val target = linkedLibraryFile(source, name, abi)
                val apk = currentPath(apkPath, materializeApk(source))
                if (apk == null || !extractEntry(apk, entryName, target)) {
                    openError.value = "$entryName is not in the package"
                } else {
                    if (name.endsWith(".hbc", true) || name.endsWith(".bundle", true)) {
                        loadHermes(target.absolutePath, name, origin = origin)
                    } else if (!openElf(target.absolutePath, name, null, origin)) {
                        return@launch
                    }
                    withContext(Dispatchers.Main) { packageBrowser.close() }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                openError.value = "Could not open $name: ${e.message}"
            } finally {
                _nativeLinkOpening.value = null
                withContext(NonCancellable + Dispatchers.Main) { onDone() }
            }
        }
    }

    /** Links the package's DEX `native` declarations to its `.so` code. */
    fun loadNativeLinks() {
        val source = _apkSource.value ?: return
        val key = source.key
        nativeLinksJob?.cancel()
        // Cleared before the dispatcher picks the work up, so the sheet never
        // shows the previous package's rows while this one is scanned.
        _nativeLinks.value = null
        _nativeLinksError.value = null
        _nativeLinksLoading.value = true
        nativeLinksJob = viewModelScope.launch(nativeDispatcher) {
            try {
                val paths = materializeApk(source)
                if (paths.isEmpty()) {
                    _nativeLinksError.value = "Could not read ${source.label}"
                    return@launch
                }
                val report = JNIBridge.apkNativeLinks(paths)
                if (report == null) {
                    _nativeLinksError.value = "Could not read native links from ${source.label}"
                    return@launch
                }
                if (report.error != null) {
                    _nativeLinksError.value =
                        "Could not read native links from ${source.label}: ${report.error}"
                    return@launch
                }
                // A scan whose package was replaced by a newer selection is dropped.
                if (_apkSource.value?.key != key) return@launch
                _nativeLinks.value = implementedFirst(report)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (_apkSource.value?.key != key) return@launch
                _nativeLinksError.value = "Could not read ${source.label}: ${e.message}"
            } finally {
                if (_apkSource.value?.key == key) _nativeLinksLoading.value = false
            }
        }
    }

    /**
     * Extracts one row's library from the package and lands on its address in
     * Disasm, reusing the bridge when that `.so` is already the open file.
     */
    fun openNativeLink(row: NativeLinkRow) {
        val source = _apkSource.value ?: return
        if (!row.implemented) return
        viewModelScope.launch(nativeDispatcher) {
            _nativeLinkOpening.value = row.key
            try {
                val apkPaths = materializeApk(source)
                if (apkPaths.isEmpty()) {
                    openError.value = "The package is no longer readable"
                    return@launch
                }
                val target = linkedLibraryFile(source, row.library, row.abi)
                // An installed app keeps its libraries in a split of their own.
                val origin = apkPaths.firstNotNullOfOrNull { apk ->
                    extractLibrary(apk, row.abi, row.library, target)?.let { PackageOrigin(source, apk, it) }
                }
                if (origin == null) {
                    openError.value = "lib/${row.abi}/${row.library} is not in the package"
                    return@launch
                }
                val alreadyOpen = _bridge.value?.path == target.absolutePath
                if (alreadyOpen || openElf(target.absolutePath, row.library, null, origin)) {
                    selectFunction(row.address, row.symbol.ifEmpty { row.methodName })
                    codeSubTab.value = 0
                    showCode()
                    _nativeLinkJump.value += 1
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                openError.value = "Could not open ${row.library}: ${e.message}"
            } finally {
                _nativeLinkOpening.value = null
            }
        }
    }

    /**
     * A real path for the package: installed paths as-is, a SAF URI copied
     * once. The package screen and the native link scan can ask together.
     */
    @Synchronized
    private fun materializeApk(source: ApkSource): List<String> {
        if (source.paths.all { File(it).exists() } && source.paths.isNotEmpty()) return source.paths
        if (source.packageName != null) {
            return installedPaths(appContext.packageManager, source.packageName)
                ?: throw IOException("${source.label} is no longer installed")
        }
        if (source.paths.isNotEmpty()) return source.paths
        val uri = source.uri ?: return emptyList()
        val out = File(appContext.cacheDir, apkCacheName(uri, source.label))
        if (!out.exists() || out.length() == 0L || cachedCopyIsStale(uri.toUri(), out)) {
            val input = appContext.contentResolver.openInputStream(uri.toUri())
                ?: throw java.io.IOException("the package can no longer be opened")
            // Copy beside the target and rename, so a failed read never leaves
            // a truncated package for the next tap to analyze.
            val part = File(out.absolutePath + ".part")
            try {
                input.use { bytes -> FileOutputStream(part).use { bytes.copyTo(it) } }
                if (!part.renameTo(out)) throw java.io.IOException("cannot cache the package")
            } finally {
                part.delete()
            }
        }
        out.setLastModified(System.currentTimeMillis())
        pruneApkCache(out)
        return listOf(out.absolutePath)
    }

    /**
     * A cached package is the whole APK, so only the newest few are kept: the
     * one just opened plus two others. Nothing else prunes this folder.
     */
    private fun pruneApkCache(current: File) {
        appContext.cacheDir.listFiles { file ->
            file.name.startsWith("apk_") && file.name.endsWith(".apk")
        }
            ?.filter { it != current }
            ?.sortedByDescending { it.lastModified() }
            ?.drop(2)
            ?.forEach { it.delete() }
    }

    /** True when the provider reports a size that the cached copy no longer has. */
    private fun cachedCopyIsStale(uri: Uri, cached: File): Boolean = runCatching {
        appContext.contentResolver.query(
            uri,
            arrayOf(android.provider.OpenableColumns.SIZE),
            null,
            null,
            null
        )?.use { cursor ->
            val column = cursor.getColumnIndex(android.provider.OpenableColumns.SIZE)
            if (column < 0 || !cursor.moveToFirst() || cursor.isNull(column)) {
                false
            } else {
                val size = cursor.getLong(column)
                size > 0 && size != cached.length()
            }
        } ?: false
    }.getOrDefault(false)

    /** Linked methods before the missing ones, each group by class and name. */
    private fun implementedFirst(report: NativeLinksReport): NativeLinksReport = report.copy(
        links = report.links.sortedWith(
            compareBy({ !it.implemented }, { it.className }, { it.methodName })
        )
    )

    /** Unpacks a library; returns its full name in the package, null without one. */
    private fun extractLibrary(apkPath: String, abi: String, library: String, out: File): String? =
        try {
            ZipFile(apkPath).use { zip ->
                val entry = zip.getEntry("lib/$abi/$library")
                    ?: zip.entries().asSequence().firstOrNull { it.name.endsWith("/$abi/$library") }
                    ?: return extractFromSplit(zip, "lib/$abi/$library", out)
                val part = File(out.absolutePath + ".part")
                try {
                    zip.getInputStream(entry).use { bytes ->
                        FileOutputStream(part).use { bytes.copyTo(it) }
                    }
                    if (part.length() == 0L || !part.renameTo(out)) return null
                } finally {
                    part.delete()
                }
                entry.name
            }
        } catch (_: Exception) {
            null
        }

    /** One member by its full name, `split.apk!/lib/…` for a split bundle. */
    private fun extractEntry(apkPath: String, name: String, out: File): Boolean {
        ZipFile(apkPath).use { zip ->
            val split = zip.getEntry(name.substringBefore("!/")).takeIf { "!/" in name }
            if (split != null) return extractFromSplit(zip, name.substringAfter("!/"), out, split.name) != null
            val entry = zip.getEntry(name) ?: return false
            val part = File(out.absolutePath + ".part")
            try {
                zip.getInputStream(entry).use { bytes -> FileOutputStream(part).use { bytes.copyTo(it) } }
                return part.renameTo(out)
            } finally {
                part.delete()
            }
        }
    }

    /** The library inside one of the APKs a bundle (.apks, .xapk, .apkm) holds. */
    private fun extractFromSplit(
        bundle: ZipFile, name: String, out: File, only: String? = null
    ): String? {
        val part = File(out.absolutePath + ".part")
        try {
            for (split in bundle.entries()) {
                if (!split.name.endsWith(".apk", ignoreCase = true)) continue
                if (only != null && split.name != only) continue
                ZipInputStream(bundle.getInputStream(split)).use { zip ->
                    while (true) {
                        val entry = zip.nextEntry ?: break
                        if (entry.name != name) continue
                        FileOutputStream(part).use { zip.copyTo(it) }
                        return if (part.renameTo(out)) "${split.name}!/$name" else null
                    }
                }
            }
            return null
        } finally {
            part.delete()
        }
    }

    /** Where a library of this package is unpacked; older ones make room. */
    private fun linkedLibraryFile(source: ApkSource, library: String, abi: String): File {
        val out = File(appContext.cacheDir, linkedLibraryName(source.key, library, abi))
        appContext.cacheDir.listFiles { file ->
            file.name.startsWith("link_") &&
                file != out &&
                file.absolutePath != _bridge.value?.path &&
                file.absolutePath != hermesPath
        }
            ?.sortedByDescending { it.lastModified() }
            ?.drop(3)
            ?.forEach { it.delete() }
        return out
    }

    // Hermes bytecode (.hbc / index.android.bundle): a second document kind
    // with its own native handle and state, never coexisting with an ELF
    // (opening one closes the other).

    private var hermesBridge: HermesBridge? = null

    /** Path of the mapped bundle while one is open; cleared with the bridge. */
    private var hermesPath: String? = null

    // The filter the Files list shows, so a patch can re-read the same page.
    private var hermesFunctionQuery = ""

    /** Non-null while a Hermes bundle is the open document. */
    private val _hermesSummary = MutableStateFlow<HermesSummary?>(null)
    val hermesSummary: StateFlow<HermesSummary?> = _hermesSummary.asStateFlow()

    private val _hermesFunctions = MutableStateFlow<List<HermesFunction>>(emptyList())
    val hermesFunctions: StateFlow<List<HermesFunction>> = _hermesFunctions.asStateFlow()

    private val _hermesFunctionTotal = MutableStateFlow(0)
    val hermesFunctionTotal: StateFlow<Int> = _hermesFunctionTotal.asStateFlow()

    private val _hermesSelected = MutableStateFlow<HermesFunction?>(null)
    val hermesSelected: StateFlow<HermesFunction?> = _hermesSelected.asStateFlow()

    private val _hermesDisasm = MutableStateFlow<HermesDisassembly?>(null)
    val hermesDisasm: StateFlow<HermesDisassembly?> = _hermesDisasm.asStateFlow()

    private val _hermesJs = MutableStateFlow<HermesJs?>(null)
    val hermesJs: StateFlow<HermesJs?> = _hermesJs.asStateFlow()

    private val _hermesBusy = MutableStateFlow(false)
    val hermesBusy: StateFlow<Boolean> = _hermesBusy.asStateFlow()

    // / Token for the Hermes decompile call that is running right now, or null.
    // / The screen cancels it with [cancelHermesDecompile].
    private val _hermesDecompileToken = MutableStateFlow<Long?>(null)
    val hermesDecompileToken: StateFlow<Long?> = _hermesDecompileToken.asStateFlow()

    private val _hermesError = MutableStateFlow<String?>(null)
    val hermesError: StateFlow<String?> = _hermesError.asStateFlow()

    private val _hermesHex = MutableStateFlow<HermesHexPage?>(null)
    val hermesHex: StateFlow<HermesHexPage?> = _hermesHex.asStateFlow()

    /** Rows of the string-table sheet, filtered by the native side. */
    private val _hermesStrings = MutableStateFlow<List<HermesString>>(emptyList())
    val hermesStrings: StateFlow<List<HermesString>> = _hermesStrings.asStateFlow()

    @Volatile private var hermesStringQuery = ""
    private val _hermesStringTotal = MutableStateFlow(0)
    val hermesStringTotal: StateFlow<Int> = _hermesStringTotal.asStateFlow()

    /** True while the string table is being read, so the pane can show a spinner. */
    private val _hermesStringsLoading = MutableStateFlow(false)
    val hermesStringsLoading: StateFlow<Boolean> = _hermesStringsLoading.asStateFlow()

    /** The string whose xrefs are on screen, plus which functions load it. */
    private val _hermesXrefString = MutableStateFlow<HermesString?>(null)
    val hermesXrefString: StateFlow<HermesString?> = _hermesXrefString.asStateFlow()

    /** Functions a jump came from, newest last; drives ← in Code > Disasm. */

    private val _hermesXrefs = MutableStateFlow<List<HermesStringXref>>(emptyList())
    val hermesXrefs: StateFlow<List<HermesStringXref>> = _hermesXrefs.asStateFlow()

    private val _hermesXrefsBusy = MutableStateFlow(false)
    val hermesXrefsBusy: StateFlow<Boolean> = _hermesXrefsBusy.asStateFlow()

    /** The function whose Calls sheet is open, and its callers/closures. */
    private val _hermesCalls = MutableStateFlow<HermesFunctionCalls?>(null)
    val hermesCalls: StateFlow<HermesFunctionCalls?> = _hermesCalls.asStateFlow()

    /** True while the scan for the open sheet runs: an empty sheet is a result. */
    private val _hermesCallsBusy = MutableStateFlow(false)
    val hermesCallsBusy: StateFlow<Boolean> = _hermesCallsBusy.asStateFlow()

    /**
     * Ask who creates [functionId] as a closure and which closures it creates.
     * Same native scan as the string xrefs: decoded once per bundle, so only the
     * first Calls tap on a big bundle waits; the sheet shows a spinner meanwhile.
     */
    fun loadHermesCalls(functionId: Int) {
        _hermesCalls.value = HermesFunctionCalls(id = functionId)
        _hermesCallsBusy.value = true
        viewModelScope.launch(nativeDispatcher) {
            val b = hermesBridge
            _hermesCalls.value = b?.functionCalls(functionId)
                ?: HermesFunctionCalls(id = functionId, error = "No bundle is open")
            _hermesCallsBusy.value = false
        }
    }

    fun clearHermesCalls() {
        _hermesCalls.value = null
        _hermesCallsBusy.value = false
    }

    /** Jump from a Calls row to that function in Code > Disasm. */
    fun openHermesCall(ref: HermesFunctionRef) {
        clearHermesCalls()
        trail.leave(here())
        _currentScreen.value = Screen.Code
        codeSubTab.value = 0
        selectHermesFunction(ref.functionId, ref.name, ref.functionOffset)
    }

    /**
     * Ask which functions load [string]. The native scan decodes every function
     * the first time and is cached per bundle afterwards, so the first tap on a
     * big bundle is the slow one; the sheet shows a spinner meanwhile.
     */
    fun loadHermesStringXrefs(string: HermesString) {
        viewModelScope.launch(nativeDispatcher) {
            val b = hermesBridge ?: return@launch
            _hermesXrefString.value = string
            _hermesXrefs.value = emptyList()
            _hermesXrefsBusy.value = true
            _hermesXrefs.value = b.stringXrefs(string.id)
            _hermesXrefsBusy.value = false
        }
    }

    fun clearHermesStringXrefs() {
        _hermesXrefString.value = null
        _hermesXrefs.value = emptyList()
        _hermesXrefsBusy.value = false
    }

    /** Jump from a string xref to the referencing function in Code > Disasm. */
    fun openHermesXref(xref: HermesStringXref) {
        clearHermesStringXrefs()
        trail.leave(here())
        _currentScreen.value = Screen.Code
        codeSubTab.value = 0
        selectHermesFunction(xref.functionId, xref.name, xref.functionOffset)
    }

    /**
     * Load the string table with [query] applied by the native side. An empty
     * query returns the head of the table, which is enough for the patch sheet.
     */
    fun loadHermesStrings(query: String = "") {
        hermesStringQuery = query
        _hermesStringsLoading.value = true
        viewModelScope.launch(nativeDispatcher) {
            try {
                val b = hermesBridge ?: return@launch
                val page = b.strings(limit = HERMES_STRING_PAGE, filter = query)
                if (page.error != null) {
                    _hermesError.value = page.error
                    return@launch
                }
                _hermesStrings.value = page.items
                _hermesStringTotal.value = page.total
            } finally {
                _hermesStringsLoading.value = false
            }
        }
    }

    /** Read one hex window of the bundle; the Code tab calls this on entry. */
    fun loadHermesHex(offset: Long, length: Long = 4096) {
        viewModelScope.launch(nativeDispatcher) {
            val b = hermesBridge ?: return@launch
            _hermesHex.value = b.hex(offset, length)
        }
    }

    fun clearHermesError() {
        _hermesError.value = null
    }

    fun loadHermes(path: String, fileName: String = "", knownKey: String? = null, origin: PackageOrigin? = null) {
        viewModelScope.launch(nativeDispatcher) {
            val name = fileName.ifBlank { File(path).name }
            _hermesBusy.value = true
            _hermesError.value = null
            val opened = HermesBridge.openPath(path, name)
            opened.onFailure { failure ->
                _hermesError.value = failure.message ?: "Not a Hermes bytecode bundle"
                _hermesBusy.value = false
                return@launch
            }
            val b = opened.getOrThrow()
            val opening = b.summary()
            if (opening.error != null) {
                b.close()
                _hermesError.value = opening.error
                _hermesBusy.value = false
                return@launch
            }
            val key = knownKey ?: runCatching { WorkspaceStore.fileKey(File(path)) }.getOrDefault("")
            val replay = hermesEdits.restore(key) { b.make(it) }
            _hermesEditCount.value = hermesEdits.count
            if (replay.refused > 0) {
                _hermesError.value =
                    "${replay.refused} of ${replay.refused + replay.applied} saved edits could not be made again"
            }
            val summary = if (replay.applied > 0) b.summary() else opening

            // One document at a time: drop the ELF view before installing this.
            withContext(Dispatchers.Main) { closeDocumentSheets() }
            clearHermesStringXrefs()
            val elf = _bridge.value
            _bridge.value = null
            try { elf?.close() } catch (_: Throwable) {}
            // The MCP server tracks the open file: with the bundle path a
            // `hbc_*` call works without one, just like the ELF tools do.
            try { JNIBridge.setCurrentFile(path, name) } catch (_: Throwable) {}
            _elfInfo.value = null
            sessionKey = ""
            _bookmarks.value = emptyList()
            _variables.value = emptyList()
            emulationRuns.clear()
            _undoDepth.value = 0
            _stringXrefs.value = emptyList()
            clearBuildDiff()
            _registerNatives.value = emptyList()
            _instructions.value = emptyList()
            _decompileText.value = ""
            _flowchartText.value = ""
            _decompilePending.value = false
            invalidateLazyViews()
            _hexBytes.value = ByteArray(0)
            _currentAddress.value = 0
            _selectedSymbolName.value = ""

            val old = hermesBridge
            hermesBridge = b
            hermesPath = path
            try { old?.close() } catch (_: Throwable) {}

            currentFileName.value = name
            _origin.value = origin
            _hermesSummary.value = summary
            _hermesSelected.value = null
            _hermesDisasm.value = null
            _hermesJs.value = null
            _hermesHex.value = null
            trail.newFile(Place(Screen.Files).takeIf { packageBrowser.state.value.open })

            hermesFunctionQuery = ""
            val page = b.functions(limit = HERMES_FUNCTION_PAGE)
            if (page.error != null) _hermesError.value = page.error
            _hermesFunctions.value = page.items
            _hermesFunctionTotal.value = page.total

            _hermesBusy.value = false
            page.items.firstOrNull()?.let { selectHermesFunction(it.id) }

            hermesKey = key
            finishResuming(key)
            if (hermesKey.isNotEmpty()) {
                store.touchSession(hermesKey, path, name, KIND_HERMES, File(path).length(), shelf.scriptKeys())
            }
            recentFiles.refresh()
        }
    }

    /**
     * Show one function's HASM and JavaScript in the Code tab. [name] and
     * [offset] stand in when the function is not on the loaded list page, which
     * is the case when a string xref jumps to it.
     */
    fun selectHermesFunction(id: Int, name: String? = null, offset: Long? = null) {
        viewModelScope.launch(nativeDispatcher) {
            val b = hermesBridge ?: return@launch
            var fn = resolveHermesFunction(id, name, _hermesFunctions.value) { needle ->
                hermesFunctionNamed(b, needle, id)
            }
            _hermesSelected.value = fn
            val fallbackName = name?.ifBlank { null } ?: "fn_$id"
            _selectedSymbolName.value = fn?.name?.ifBlank { fallbackName } ?: fallbackName
            _currentAddress.value = fn?.offset ?: offset ?: 0
            _hermesHex.value = null
            _hermesBusy.value = true
            _hermesError.value = null
            // Drop the previous document before the native work starts: leaving
            // a 50 KB function's HASM and JS on screen makes Compose re-measure
            // both while the new function loads, which is where the main thread
            // stalls. The Code tab shows its spinner instead.
            _hermesDisasm.value = null
            _hermesJs.value = null
            val dis = b.disassembly(id)
            if (dis.error != null) {
                _hermesDisasm.value = null
                _hermesJs.value = null
                _hermesError.value = dis.error
                _hermesBusy.value = false
                return@launch
            }
            _hermesDisasm.value = dis
            // A function past the page the Files list holds has no record in
            // `_hermesFunctions`, and a blank xref name leaves the lookup above
            // empty; the disassembly still names it, so the Code header, `Edit
            // HASM` and the Hex tab get an identity instead of claiming that no
            // function is selected.
            if (fn == null) {
                fn = hermesFunctionFromDisassembly(dis)
                _hermesSelected.value = fn
                _selectedSymbolName.value = fn.name.ifBlank { "fn_$id" }
                _currentAddress.value = fn.offset
            }
            val token = JNIBridge.createToken("hbc_decompile")
            _hermesDecompileToken.value = token
            _hermesJs.value = try {
                b.decompile(id, token)
            } finally {
                _hermesDecompileToken.value = null
            }
            _hermesBusy.value = false
        }
    }

    fun cancelHermesDecompile() {
        _hermesDecompileToken.value?.let { token -> JNIBridge.cancelToken(token) }
        _hermesDecompileToken.value = null
    }

    /**
     * The native list filtered by [name], walked page by page until the record
     * with [id] turns up: a duplicated function name can push the wanted entry
     * past the first page, and the native side caps any single page at 5,000.
     */
    private fun hermesFunctionNamed(b: HermesBridge, name: String, id: Int): HermesFunction? {
        var start = 0
        while (true) {
            val page = b.functions(offset = start, limit = HERMES_FUNCTION_PAGE, filter = name)
            if (page.error != null) return null
            page.items.firstOrNull { it.id == id }?.let { return it }
            start += HERMES_FUNCTION_PAGE
            if (page.items.isEmpty() || start >= page.total) return null
        }
    }

    /** Re-read the function list with [query] applied by the native side. */
    fun searchHermesFunctions(query: String) {
        viewModelScope.launch(nativeDispatcher) {
            hermesFunctionQuery = query
            val b = hermesBridge ?: return@launch
            val page = b.functions(limit = HERMES_FUNCTION_PAGE, filter = query)
            if (page.error != null) {
                _hermesError.value = page.error
                return@launch
            }
            _hermesFunctions.value = page.items
            _hermesFunctionTotal.value = page.total
        }
    }

    /**
     * Re-read the list and the open function from the bundle after a patch. A
     * function patch rewrites that function's body, and a string patch moves
     * every body after the string table, so the record the Code tab opened with
     * carries a stale size and offset — the Disasm header, `Edit HASM` and the
     * Hex window all read them off `hermesSelected`.
     */
    private fun refreshHermesAfterPatch(b: HermesBridge, disasm: HermesDisassembly?) {
        val page = b.functions(limit = HERMES_FUNCTION_PAGE, filter = hermesFunctionQuery)
        if (page.error == null) {
            _hermesFunctions.value = page.items
            _hermesFunctionTotal.value = page.total
        }
        val current = _hermesSelected.value ?: return
        // A function reached by an xref jump is not on the loaded page, so the
        // native lookup by name gives its record instead; a blank name falls
        // back to the disassembly, which is where the name came from.
        val fresh = _hermesFunctions.value.firstOrNull { it.id == current.id }
            ?: current.name.trim().takeIf { it.isNotEmpty() }
                ?.let { hermesFunctionNamed(b, it, current.id) }
            ?: disasm?.takeIf { it.error == null }?.let { hermesFunctionFromDisassembly(it) }
            ?: return
        _hermesSelected.value = fresh
        _selectedSymbolName.value = fresh.name.ifBlank { "fn_${current.id}" }
        _currentAddress.value = fresh.offset
    }

    /**
     * Show the open function as the bundle now has it: its record, its
     * disassembly and its JavaScript. After a patch to it, to a string it
     * loads, and after an undo.
     */
    private fun showHermesFunctionAgain(b: HermesBridge) {
        val id = _hermesSelected.value?.id
        val dis = id?.let { b.disassembly(it) }?.takeIf { it.error == null }
        dis?.let { _hermesDisasm.value = it }
        refreshHermesAfterPatch(b, dis)
        id?.let { _hermesJs.value = b.decompile(it) }
    }

    /**
     * Assemble [hasm] back into function [id]. [onDone] runs on the main thread
     * with null on success, or the reason the patch was refused.
     */
    fun patchHermesFunction(id: Int, hasm: String, onDone: (String?) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = hermesBridge
            if (b == null) {
                launch(Dispatchers.Main) { onDone("No Hermes bundle is open") }
                return@launch
            }
            _hermesBusy.value = true
            val report = b.patchFunction(id, hasm)
            _hermesBusy.value = false
            val error = report.error
            // Confirm on the main thread before the re-disassembly and
            // re-decompilation: those take seconds on a large function and used
            // to hold the toast back until they finished.
            launch(Dispatchers.Main) { onDone(error) }
            if (error == null) {
                _hermesSummary.value = _hermesSummary.value?.let {
                    it.copy(patches = report.patches, sizeBytes = report.sizeBytes)
                }
                recordHermesEdit(HermesEdit(HermesEdit.Kind.FUNCTION, id, hasm))
                showHermesFunctionAgain(b)
            } else {
                _hermesError.value = error
            }
        }
    }

    private fun HermesBridge.make(edit: HermesEdit): String? = when (edit.kind) {
        HermesEdit.Kind.STRING -> patchString(edit.id, edit.text)
        HermesEdit.Kind.FUNCTION -> patchFunction(edit.id, edit.text)
    }.error

    private suspend fun recordHermesEdit(edit: HermesEdit) {
        hermesEdits.record(edit)
        _hermesEditCount.value = hermesEdits.count
        recentFiles.refresh()
    }

    /**
     * Take back the last edit: the file is opened again and the edits before it
     * are made again. [onDone] runs on the main thread with null, or the reason.
     */
    fun undoHermesEdit(onDone: (String?) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val old = hermesBridge
            val path = hermesPath
            if (old == null || path == null) {
                launch(Dispatchers.Main) { onDone("No Hermes bundle is open") }
                return@launch
            }
            _hermesBusy.value = true
            val fresh = HermesBridge.openPath(path, old.name).getOrElse { failure ->
                _hermesBusy.value = false
                launch(Dispatchers.Main) { onDone(failure.message ?: "The file could not be opened again") }
                return@launch
            }
            val refused = hermesEdits.undo { fresh.make(it) }
            if (refused != null) {
                fresh.close()
                _hermesBusy.value = false
                launch(Dispatchers.Main) { onDone(refused) }
                return@launch
            }
            // What these asked of the old bundle no longer holds.
            withContext(Dispatchers.Main) { stringEditor.close() }
            clearHermesStringXrefs()
            clearHermesCalls()
            clearBuildDiff()
            hermesBridge = fresh
            old.close()
            _hermesEditCount.value = hermesEdits.count
            _hermesSummary.value = fresh.summary()
            _hermesBusy.value = false
            launch(Dispatchers.Main) { onDone(null) }
            _hermesHex.value?.let { loadHermesHex(it.offset) }
            loadHermesStrings(hermesStringQuery)
            showHermesFunctionAgain(fresh)
            recentFiles.refresh()
        }
    }

    /** Replace string-table entry [id]; [onDone] mirrors [patchHermesFunction]. */
    fun patchHermesString(id: Int, text: String, onDone: (String?) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = hermesBridge
            if (b == null) {
                launch(Dispatchers.Main) { onDone("No Hermes bundle is open") }
                return@launch
            }
            _hermesBusy.value = true
            val report = b.patchString(id, text)
            _hermesBusy.value = false
            val error = report.error
            // Same order as [patchHermesFunction]: the string is already in the
            // bundle, so confirm now and refresh the function records after.
            launch(Dispatchers.Main) { onDone(error) }
            if (error == null) {
                _hermesSummary.value = _hermesSummary.value?.let {
                    it.copy(patches = report.patches, sizeBytes = report.sizeBytes)
                }
                recordHermesEdit(HermesEdit(HermesEdit.Kind.STRING, id, text))
                showHermesFunctionAgain(b)
            } else {
                _hermesError.value = error
            }
        }
    }

    /** Write the (possibly patched) bundle into Download/ and report where. */
    fun exportHermesBundle(context: Context, onResult: (SaveOutcome) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = hermesBridge
            if (b == null) {
                launch(Dispatchers.Main) { onResult(SaveOutcome.Failed) }
                return@launch
            }
            val bytes = try { b.export() } catch (_: Throwable) { ByteArray(0) }
            if (bytes.isEmpty()) {
                launch(Dispatchers.Main) { onResult(SaveOutcome.Failed) }
                return@launch
            }
            val base = currentFileName.value.ifBlank { "bundle" }
            val dot = base.lastIndexOf('.')
            val outName = if (dot > 0) {
                base.substring(0, dot) + "_patched" + base.substring(dot)
            } else {
                "${base}_patched.hbc"
            }
            val outcome: SaveOutcome = try {
                SaveOutcome.Public(BinaryExport.toDownloads(context, outName, bytes))
            } catch (_: Exception) {
                SaveOutcome.Failed
            }
            launch(Dispatchers.Main) { onResult(outcome) }
        }
    }

    /** Drop the bundle and go back to no document. */
    fun closeHermes() {
        hermesPath = null
        _origin.value = null
        _hermesSummary.value = null
        _hermesFunctions.value = emptyList()
        _hermesFunctionTotal.value = 0
        _hermesSelected.value = null
        _hermesDisasm.value = null
        _hermesJs.value = null
        _hermesHex.value = null
        _hermesStrings.value = emptyList()
        _hermesStringTotal.value = 0
        _hermesStringsLoading.value = false
        trail.newFile(null)
        clearHermesStringXrefs()
        clearHermesCalls()
        stringEditor.close()
        functionIdentifier.close()
        insights.close()
        flattening.close()
        folding.close()
        tools.clear()
        clearBuildDiff()
        _hermesError.value = null
        viewModelScope.launch(nativeDispatcher) {
            val b = hermesBridge
            hermesBridge = null
            try { b?.close() } catch (_: Throwable) {}
            try { JNIBridge.setCurrentFile(null) } catch (_: Throwable) {}
            hermesKey = ""
            hermesEdits.close()
            _hermesEditCount.value = hermesEdits.count
            recentFiles.refresh()
        }
    }

    /**
     * Show [address]. A user-driven selection pushes the previous position onto
     * the navigation stack so [goBack] can return to it; restoring a position
     * (file open, back navigation) passes `pushHistory = false`.
     */
    fun selectFunction(address: Long, name: String, pushHistory: Boolean = true) {
        if (pushHistory) {
            // Only the Flowchart keeps a call chain for its ← button. A jump
            // from the symbol list, an xref or a string leaves that chain, so
            // the arrow must not offer a caller you are no longer under.
            _flowchartNavHistory.value = emptyList()
            val prevAddr = _currentAddress.value
            if (prevAddr != address) trail.leave(here())
        }
        // These are StateFlow writes — non-blocking, safe on the UI thread.
        _currentAddress.value = address
        _selectedSymbolName.value = name
        readingAt.value = address
        // Everything else runs on the single native thread. No `synchronized`
        // here: blocking the UI thread on the native lock causes ANRs.
        viewModelScope.launch(nativeDispatcher) {
            if (address == 0L) {
                // Address 0 is an undefined import, not executable code.
                _instructions.value = emptyList()
                _decompileText.value =
                    "/* selected symbol is an unresolved import at address 0 */"
                _flowchartText.value = ""
                return@launch
            }
            val b = _bridge.value ?: return@launch
            _instructions.value = b.disassemble(address, 256)
            // The C text and flowchart are built by their screens on demand:
            // decompiling here would delay the listing with work nobody asked for.
            _decompileText.value = ""
            _flowchartText.value = ""
            _decompilePending.value = false
            invalidateLazyViews()
            loadHexDump(address, 2048)
            if (sessionKey.isNotEmpty()) store.savePosition(sessionKey, address, name)
        }
    }

    /**
     * Show [address] in the Disasm listing, named from the symbol table. The
     * Flowchart's "view in Disasm" chip names a block's first instruction, which
     * can sit inside the current function or at the start of another.
     */
    fun selectAddress(address: Long) {
        if (address == 0L || address == _currentAddress.value) return
        selectFunction(address, functionNameFor(address))
    }

    /** Leaves the code on screen for the code read before it. */
    fun goBack(): Boolean = step(trail::codeBack)

    fun goForward(): Boolean = step(trail::codeForward)

    /** A step through the code that stays on the screen and tab in use. */
    private fun step(take: (Place) -> Place?): Boolean {
        val here = here()
        val place = take(here) ?: return false
        show(place.copy(screen = here.screen, codeTab = here.codeTab, analysisTab = here.analysisTab))
        return true
    }

    /**
     * Follow a call from the Flowchart, IDA-style: show [calleeAddress] and keep
     * the caller on [flowchartNavHistory] for [flowchartBack].
     *
     * The app-wide back stack is pushed too (the callee is a normal navigation),
     * and any navigation started elsewhere clears the flowchart history — the
     * arrow only makes sense inside one call chain.
     */
    fun flowchartJumpToCallee(
        calleeAddress: Long,
        calleeName: String? = null,
        callerBlockId: Int? = null
    ) {
        val from = _currentAddress.value
        if (calleeAddress == 0L || calleeAddress == from) return
        val caller = FlowchartNavPoint(from, _selectedSymbolName.value, callerBlockId)
        val history = _flowchartNavHistory.value
        selectFunction(calleeAddress, calleeName ?: functionNameFor(calleeAddress))
        if (from != 0L) {
            _flowchartNavHistory.value = (history + caller).takeLast(MAX_FLOWCHART_NAV)
        }
    }

    /** Return to the caller the Flowchart came from; false when there is none. */
    fun flowchartBack(): Boolean {
        val stack = _flowchartNavHistory.value
        val prev = stack.lastOrNull() ?: return false
        // The jump pushed the app-wide stack too, so its pop lands on the same
        // caller and keeps the top bar's back arrow consistent. goBack pops the
        // flowchart history as well; the direct select is the fallback for a
        // call chain whose app-wide entries are gone.
        val landed = if (goBack()) {
            // A back step that did not land on this caller must not position
            // the Flowchart on a block id that belongs to another function.
            _currentAddress.value == prev.address
        } else {
            _flowchartNavHistory.value = stack.dropLast(1)
            selectFunction(prev.address, prev.name, pushHistory = false)
            true
        }
        if (landed && prev.blockId != null) {
            flowchartTargetBlock.value = FlowchartTarget(prev.address, prev.blockId)
        }
        return true
    }

    /**
     * Keep the Flowchart's ← in step with a back step: drop the caller that was
     * just entered, or clear the chain when the back went somewhere it does not
     * cover (an xref followed from another tab).
     */
    private fun syncFlowchartHistoryAfterBack(target: Long) {
        val stack = _flowchartNavHistory.value
        _flowchartNavHistory.value =
            if (stack.lastOrNull()?.address == target) stack.dropLast(1) else emptyList()
    }

    /** Symbol name at [address], or the recovered `sub_XXXXXXXX` form. */
    private fun functionNameFor(address: Long): String =
        _elfInfo.value?.syms?.firstOrNull { it.value == address }?.displayName
            ?: "sub_%08X".format(address)

    /**
     * Recover function starts in a stripped binary. The recovered functions are
     * installed as `sub_XXXXXXXX` symbols, so the symbol list, xrefs and call
     * hierarchy all see them; [getInfo] is refreshed on success.
     */
    /** String xrefs from function discovery: string vaddr -> referencing code addr. */
    private val _stringXrefs = MutableStateFlow<List<StringXref>>(emptyList())
    val stringXrefs: StateFlow<List<StringXref>> = _stringXrefs.asStateFlow()

    /**
     * Jump to the function containing the code that references [stringAddr].
     * Falls back to selecting the code address directly when no function
     * contains it.
     */
    fun jumpToStringReference(stringAddr: Long) {
        val code = _stringXrefs.value.firstOrNull { it.strAddr == stringAddr }?.codeAddr ?: return
        val fn = _elfInfo.value?.syms
            ?.filter { it.value <= code && it.value + (it.size.takeIf { s -> s > 0 } ?: 1) > code && it.value != 0L }
            ?.maxByOrNull { it.value }
        selectFunction(fn?.value ?: code, fn?.displayName ?: "sub_%08X".format(code))
    }

    fun recoverFunctions(onComplete: (DiscoveryResult) -> Unit = {}) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) { onComplete(DiscoveryResult(error = "No binary loaded")) }
                return@launch
            }
            val res = b.discoverFunctions()
            if (res.error == null) {
                _stringXrefs.value = res.stringRefs
                if (res.added > 0) {
                    _elfInfo.value = b.getInfo()
                }
            }
            launch(Dispatchers.Main) { onComplete(res) }
        }
    }

    /** The star of the function on screen, whichever of its addresses is open. */
    private fun toggleFunctionBookmark() {
        val at = _currentAddress.value
        val marked = _bookmarks.value.any { it.address == at }
        val address = if (marked) at else _elfInfo.value?.functionStart(at) ?: at
        toggleBookmark(address, _selectedSymbolName.value)
    }

    fun toggleBookmark(address: Long, name: String) {
        if (sessionKey.isEmpty() || address == 0L) return
        viewModelScope.launch(nativeDispatcher) {
            if (_bookmarks.value.any { it.address == address }) {
                store.removeBookmark(sessionKey, address)
            } else if (_bookmarks.value.size >= MAX_BOOKMARKS) {
                openError.value = "Bookmark limit reached ($MAX_BOOKMARKS) — remove one to add another"
            } else {
                store.addBookmark(sessionKey, address, name)
            }
            _bookmarks.value = store.bookmarks(sessionKey)
        }
    }

    /** The user's note on a function. A note needs a bookmark, so a first one adds it. */
    fun setNote(address: Long, name: String, note: String) {
        if (sessionKey.isEmpty() || address == 0L) return
        viewModelScope.launch(nativeDispatcher) {
            when {
                _bookmarks.value.any { it.address == address } -> store.setNote(sessionKey, address, note)
                note.isEmpty() -> return@launch
                _bookmarks.value.size >= MAX_BOOKMARKS -> {
                    openError.value = "Bookmark limit reached ($MAX_BOOKMARKS) — remove one to add another"
                    return@launch
                }
                else -> store.addBookmark(sessionKey, address, name, note)
            }
            _bookmarks.value = store.bookmarks(sessionKey)
        }
    }

    /** Bookmarks several functions; [onAdded] gets how many were new. */
    fun addBookmarks(rows: List<Pair<Long, String>>, onAdded: (Int) -> Unit) {
        if (sessionKey.isEmpty()) return
        viewModelScope.launch(nativeDispatcher) {
            val known = _bookmarks.value.mapTo(HashSet()) { it.address }
            val room = (MAX_BOOKMARKS - known.size).coerceAtLeast(0)
            val fresh = rows.filter { it.first != 0L && it.first !in known }
            val added = fresh.take(room)
            added.forEach { (address, name) -> store.addBookmark(sessionKey, address, name) }
            _bookmarks.value = store.bookmarks(sessionKey)
            if (added.size < fresh.size) {
                openError.value = "Bookmark limit reached ($MAX_BOOKMARKS) — remove one to add another"
            }
            launch(Dispatchers.Main) { onAdded(added.size) }
        }
    }

    fun removeBookmark(id: Long) {
        if (sessionKey.isEmpty()) return
        viewModelScope.launch(nativeDispatcher) {
            val record = _bookmarks.value.firstOrNull { it.id == id } ?: return@launch
            store.removeBookmark(record.fileKey, record.address)
            _bookmarks.value = store.bookmarks(sessionKey)
        }
    }

    /**
     * Re-open a remembered file from its copy, checked by content. Without one
     * the record stays: its names, bookmarks and patches belong to the content,
     * so they come back when the user opens the file from where it is. An app
     * opens from where it is installed.
     */
    fun openRecent(session: SessionRecord, onComplete: (Boolean) -> Unit = {}) {
        if (session.kind == KIND_PACKAGE) {
            viewModelScope.launch {
                val paths = withContext(Dispatchers.IO) { installedPaths(appContext.packageManager, session.path) }
                if (paths != null) {
                    setApkSource(ApkSource(label = session.displayName, paths = paths, packageName = session.path))
                    packageBrowser.open()
                } else {
                    recentFiles.refresh()
                }
                onComplete(paths != null)
            }
            return
        }
        viewModelScope.launch(nativeDispatcher) {
            val file = recentFiles.locate(session)
            when {
                file == null -> recentFiles.refresh()
                session.kind == KIND_HERMES ->
                    loadHermes(file.path, session.displayName, knownKey = session.fileKey)
                else -> loadElf(file.path, session.displayName, knownKey = session.fileKey)
            }
            launch(Dispatchers.Main) { onComplete(file != null) }
        }
    }

    private fun List<Int>.asBytes(): ByteArray = ByteArray(size) { this[it].toByte() }

    /**
     * Persist one applied patch so it survives a re-open and can be undone.
     * The native undo stack is in-memory only; this table is the durable copy.
     */
    private suspend fun recordJournal(
        address: Long,
        kind: String,
        original: ByteArray,
        patched: ByteArray
    ) {
        if (sessionKey.isEmpty() || address == 0L) return
        if (original.isEmpty() || patched.isEmpty()) return
        store.appendJournal(sessionKey, address, kind, original, patched)
        _journalRows.value = store.journal(sessionKey).map {
            JournalRow(it.address, it.kind, it.original, it.patched, it.created)
        }
    }

    fun applyQuickPatch(address: Long, patchType: Int, isThumb: Boolean = false, onComplete: (PatchResult) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: return@launch
            val res = b.quickPatch(address, patchType, isThumb)
            // Report on the main thread before the reload: re-disassembling and
            // decompiling a large function takes long enough that the toast used
            // to arrive a second or more after the tap.
            launch(Dispatchers.Main) { onComplete(res) }
            if (res.success) {
                _undoDepth.value = b.undoLen()
                recordJournal(address, "quick", res.original_bytes.asBytes(), res.patched_bytes.asBytes())
                refreshAfterPatch(listOf(address until address + res.patched_bytes.size))
            }
        }
    }

    /**
     * Replaces the instructions at [addresses] with NOPs. Each is a patch of
     * its own, to be undone one by one. [onComplete] gets how many were
     * replaced and the first error.
     */
    fun nopRows(addresses: List<Long>, onComplete: (Int, String?) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: return@launch
            val touched = mutableListOf<LongRange>()
            var error: String? = null
            for (address in addresses) {
                val res = b.quickPatch(address, NOP_PATCH, false)
                if (!res.success) {
                    error = res.error ?: "Patch failed"
                    break
                }
                recordJournal(address, "quick", res.original_bytes.asBytes(), res.patched_bytes.asBytes())
                touched += address until address + res.patched_bytes.size
            }
            launch(Dispatchers.Main) { onComplete(touched.size, error) }
            if (touched.isNotEmpty()) {
                _undoDepth.value = b.undoLen()
                refreshAfterPatch(touched)
            }
        }
    }

    // / Revert the most recent patch (quick, assemble, plugin, propagate, or hex).
    // / Returns the reverted address, or -1 if nothing to undo.
    /** Says that a patch was made, with a button that takes it back. */
    fun sayPatched(text: String) = Messages.show(
        text,
        error = false,
        action = MessageAction("Undo") {
            undoLastPatch { address ->
                Messages.show(if (address >= 0) "Undid patch at 0x${address.toString(16)}" else "Nothing to undo")
            }
        }
    )

    /** [sayPatched] for a patch that may have been refused. */
    fun sayPatch(result: PatchResult, done: String) =
        if (result.success) sayPatched(done) else Messages.show(result.error ?: "Patch failed", error = true)

    fun undoLastPatch(onComplete: (Long) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) { onComplete(-1L) }
                return@launch
            }
            val addr = b.undoLast()
            _undoDepth.value = b.undoLen()
            if (addr >= 0) {
                if (sessionKey.isNotEmpty()) {
                    store.removeLatestJournalAt(sessionKey, addr)
                    _journalRows.value = store.journal(sessionKey).map {
                        JournalRow(it.address, it.kind, it.original, it.patched, it.created)
                    }
                }
                _hexBytes.value = b.readBytes(_hexStartAddress.value, 2048)
            }
            // Same order as the patches: confirm first, reload after. The undone
            // byte count is not carried back, so the reload is not gated here.
            launch(Dispatchers.Main) {
                if (addr >= 0) insights.undone(addr)
                onComplete(addr)
            }
            if (addr >= 0) refreshAfterPatch(null)
        }
    }

    // / Suspending variant that always runs on the single native thread.
    // / Never call JNIBridge native methods directly from the UI thread.
    suspend fun getXrefsFor(address: Long): List<XRefItem> =
        withContext(nativeDispatcher) {
            _bridge.value?.getXrefs(address) ?: emptyList()
        }

    fun loadXrefsFor(address: Long, onResult: (List<XRefItem>) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) { onResult(emptyList()) }
                return@launch
            }
            val xrefs = b.getXrefs(address)
            launch(Dispatchers.Main) { onResult(xrefs) }
        }
    }

    /**
     * Neutralize every caller in [addresses] by NOP-ing the branch instruction
     * at each site. Sequential on the single native thread; each write goes
     * through the validated quick-patch path and is recorded for undo.
     */
    fun patchCallers(
        addresses: List<Long>,
        onComplete: (applied: Int, skipped: Int) -> Unit
    ) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) { onComplete(0, addresses.size) }
                return@launch
            }
            var applied = 0
            var skipped = 0
            val touched = mutableListOf<LongRange>()
            for (addr in addresses) {
                // 1 is NOP.
                val res = b.quickPatch(addr, 1, false)
                if (res.success) {
                    recordJournal(addr, "nop-caller", res.original_bytes.asBytes(), res.patched_bytes.asBytes())
                    touched += addr until addr + res.patched_bytes.size
                    applied++
                } else {
                    skipped++
                }
            }
            _undoDepth.value = b.undoLen()
            // Confirm first, reload after. Call sites usually live in other
            // functions, so the gate skips the re-disassembly for most of them.
            launch(Dispatchers.Main) { onComplete(applied, skipped) }
            refreshAfterPatch(touched)
        }
    }

    // / Suspending variant that always runs on the single native thread.
    suspend fun getHierarchy(address: Long): CallHierarchy =
        withContext(nativeDispatcher) {
            _bridge.value?.getHierarchy(address) ?: CallHierarchy()
        }

    fun loadHierarchy(address: Long, onResult: (CallHierarchy) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) { onResult(CallHierarchy()) }
                return@launch
            }
            val hierarchy = b.getHierarchy(address)
            launch(Dispatchers.Main) { onResult(hierarchy) }
        }
    }

    /** Register the Trace dialog starts from for the loaded image's ABI. */
    fun traceDefaultRegister(): String = (_elfInfo.value?.emuArch ?: EmuArch.UNKNOWN).traceRegister

    /** Definition chain and uses of [target] in the function containing [address]. */
    fun loadTraceValue(address: Long, target: String, onResult: (TraceValueReport) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) {
                    onResult(TraceValueReport(target = target, error = "No binary loaded"))
                }
                return@launch
            }
            val report = b.traceValue(address, target)
            launch(Dispatchers.Main) { onResult(report) }
        }
    }

    fun renameFunction(address: Long, newName: String, onComplete: (Boolean) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) { onComplete(false) }
                return@launch
            }
            val ok = b.renameFunction(address, newName)
            if (ok) {
                if (sessionKey.isNotEmpty()) store.saveRename(sessionKey, address, newName)
                // Decompiled code names other functions too.
                val shown = _currentAddress.value
                if (address == (_elfInfo.value?.functionStart(shown) ?: shown)) _selectedSymbolName.value = newName
                val info = b.getInfo()
                _elfInfo.value = info
            }
            launch(Dispatchers.Main) { onComplete(ok) }
            // The name annotates the listing, so the reload is never skipped.
            if (ok) refreshAfterPatch(null)
        }
    }

    /**
     * Names and types a parameter or local of the function at [address] in the
     * decompiled code; [onComplete] gets null, or why it was refused. An empty
     * name and type forget the variable.
     */
    fun renameVariable(address: Long, variable: String, name: String, type: String, onComplete: (String?) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) { onComplete("No library is open") }
                return@launch
            }
            val result = b.setVariable(address, variable, name.trim(), type.trim())
            result.getOrNull()?.let { function ->
                if (sessionKey.isNotEmpty()) {
                    store.saveVariable(sessionKey, function, variable, name.trim(), type.trim())
                    _variables.value = store.variables(sessionKey)
                }
            }
            launch(Dispatchers.Main) { onComplete(result.exceptionOrNull()?.message) }
            if (result.isSuccess) refreshAfterPatch(null)
        }
    }

    fun assemblePatch(address: Long, text: String, onComplete: (PatchResult) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) { onComplete(PatchResult(error = "No binary loaded")) }
                return@launch
            }
            val res = b.assemblePatch(address, text)
            // Same order as [applyQuickPatch]: confirm first, reload after.
            launch(Dispatchers.Main) { onComplete(res) }
            if (res.success) {
                _undoDepth.value = b.undoLen()
                recordJournal(res.address, "assemble", res.original_bytes.asBytes(), res.patched_bytes.asBytes())
                refreshAfterPatch(listOf(address until address + res.patched_bytes.size))
            }
        }
    }

    private val gson = com.google.gson.Gson()
    private val pluginShelf = PluginShelf(File(app.filesDir, "plugins"))

    // Both must be declared before _plugins: defaultBuiltInPlugins() (the
    // _plugins initializer) writes to the accumulator and publishes into the
    // flow on load failure. Kotlin initializes properties top-to-bottom;
    // declaring the flow after _plugins caused an NPE.
    private val builtInLoadErrorsAccumulator = mutableListOf<String>()
    private val builtInLoadErrorsFlow = MutableStateFlow<List<String>>(emptyList())
    val builtInLoadErrors: StateFlow<List<String>> = builtInLoadErrorsFlow.asStateFlow()

    private val _plugins = MutableStateFlow<List<LoadedPlugin>>(defaultBuiltInPlugins())
    val plugins: StateFlow<List<LoadedPlugin>> = _plugins.asStateFlow()

    private val _isRunningPlugins = MutableStateFlow(false)
    val isRunningPlugins: StateFlow<Boolean> = _isRunningPlugins.asStateFlow()

    private fun defaultBuiltInPlugins(): List<LoadedPlugin> {
        // Plugin manifests live in assets/plugins/*.json.
        val builtInJsons: List<String> = try {
            val names = appContext.assets.list("plugins")
                ?.filter { it.endsWith(".json") }
                ?.sorted()
                ?: emptyList()
            names.mapNotNull { name ->
                try {
                    appContext.assets.open("plugins/$name")
                        .bufferedReader().use { it.readText() }
                } catch (e: Exception) {
                    builtInLoadErrorsAccumulator.add(
                        "$name: ${e.message ?: e.javaClass.simpleName}"
                    )
                    null
                }
            }
        } catch (e: Exception) {
            builtInLoadErrorsAccumulator.add(
                "assets/plugins: ${e.message ?: e.javaClass.simpleName}"
            )
            emptyList()
        }
        // LazyColumn keys rows on manifest.id; a duplicate would crash the
        // Plugins tab, so later files with an already-seen id are skipped.
        val loaded = mutableListOf<LoadedPlugin>()
        builtInJsons.forEach { raw ->
            try {
                val manifest = gson.fromJson(raw, PluginManifest::class.java)
                if (loaded.any { it.manifest.id == manifest.id }) {
                    builtInLoadErrorsAccumulator.add("${manifest.id}: duplicate plugin id, skipped")
                } else {
                    loaded.add(
                        LoadedPlugin(
                            manifest = manifest,
                            rawJson = raw,
                            enabled = manifest.defaultEnabled,
                            isBuiltIn = true
                        )
                    )
                }
            } catch (e: Exception) {
                // Best-effort plugin id for the error message; the JSON is broken
                // so gson can't produce a manifest, but the id often still parses.
                val guessId = Regex("\"id\"\\s*:\\s*\"([^\"]+)\"")
                    .find(raw)?.groupValues?.getOrNull(1) ?: "<unknown>"
                builtInLoadErrorsAccumulator.add("$guessId: ${e.message ?: e.javaClass.simpleName}")
            }
        }
        addHomePlugins(loaded)
        pluginShelf.all().forEach { raw ->
            val manifest = runCatching { gson.fromJson(raw, PluginManifest::class.java) }.getOrNull() ?: return@forEach
            loaded.removeAll { it.manifest.id == manifest.id }
            loaded.add(0, LoadedPlugin(manifest = manifest, rawJson = raw, enabled = true, isBuiltIn = false))
        }
        // Publish the collected errors (field set happened during this init).
        builtInLoadErrorsFlow.value = builtInLoadErrorsAccumulator.toList()
        return loaded
    }

    /**
     * The user's own manifests (the .json files in `<home>/plugins`), the same folder the
     * MCP server's `list_plugins` / `run_plugin` read. One with the id of a
     * bundled plugin replaces it, as on the MCP side. Read errors (no storage
     * access, a broken file) are reported with the built-in load errors.
     */
    private fun addHomePlugins(loaded: MutableList<LoadedPlugin>) {
        val dir = java.io.File(McpServer.homeFolder(appContext), "plugins")
        val files = runCatching {
            dir.listFiles { f -> f.isFile && f.name.endsWith(".json") }?.sortedBy { it.name }
        }.getOrNull() ?: return
        val seen = mutableSetOf<String>()
        files.forEach { file ->
            try {
                val raw = file.readText()
                val manifest: PluginManifest? = gson.fromJson(raw, PluginManifest::class.java)
                if (manifest == null || manifest.id.isBlank() || manifest.name.isBlank()) {
                    builtInLoadErrorsAccumulator.add("${file.name}: needs non-empty 'id' and 'name'")
                    return@forEach
                }
                if (!seen.add(manifest.id)) {
                    builtInLoadErrorsAccumulator.add("${file.name}: duplicate plugin id ${manifest.id}, skipped")
                    return@forEach
                }
                val plugin = LoadedPlugin(
                    manifest = manifest,
                    rawJson = raw,
                    enabled = manifest.defaultEnabled,
                    isBuiltIn = false
                )
                val index = loaded.indexOfFirst { it.manifest.id == manifest.id }
                if (index >= 0) loaded[index] = plugin else loaded.add(plugin)
            } catch (e: Exception) {
                builtInLoadErrorsAccumulator.add("${file.name}: ${e.message ?: e.javaClass.simpleName}")
            }
        }
    }

    fun importPluginJson(rawInput: String, defaultName: String = "Custom Rhai Script"): Result<PluginManifest> {
        return try {
            val trimmed = rawInput.trim()
            val (manifest, finalJson) = if (trimmed.startsWith("{")) {
                val m = gson.fromJson(trimmed, PluginManifest::class.java)
                    ?: return Result.failure(IllegalArgumentException("Empty plugin JSON"))
                if (m.id.isBlank() || m.name.isBlank()) {
                    return Result.failure(IllegalArgumentException("Plugin must have non-empty 'id' and 'name'"))
                }
                m to trimmed
            } else {
                if (trimmed.isEmpty()) {
                    return Result.failure(IllegalArgumentException("Empty script"))
                }
                val id = "rhai-${System.currentTimeMillis()}"
                val m = PluginManifest(
                    id = id,
                    name = defaultName,
                    version = "1.0",
                    author = "User",
                    description = "Custom Rhai analysis script",
                    script = trimmed
                )
                m to gson.toJson(m)
            }
            pluginShelf.save(manifest.id, finalJson)
            val newPlugin = LoadedPlugin(
                manifest = manifest,
                rawJson = finalJson,
                enabled = true,
                isBuiltIn = false
            )
            val current = _plugins.value.toMutableList()
            val existingIdx = current.indexOfFirst { it.manifest.id == manifest.id }
            if (existingIdx >= 0) {
                current[existingIdx] = newPlugin
            } else {
                current.add(0, newPlugin)
            }
            _plugins.value = current
            Result.success(manifest)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun removePlugin(id: String) {
        pluginShelf.remove(id)
        _plugins.value = _plugins.value.filterNot { it.manifest.id == id && !it.isBuiltIn }
    }

    /** The plugin running now, and whether the rest of a Run All is wanted. */
    @Volatile private var pluginToken: Long? = null

    @Volatile private var pluginsStopped = false

    private fun runCancelable(bridge: JNIBridge, json: String): PluginReport {
        val token = JNIBridge.createToken("run_plugin")
        pluginToken = token
        return try {
            // Stopped between two plugins: this one ends at its first check.
            if (pluginsStopped) JNIBridge.cancelToken(token)
            bridge.runPlugin(json, token)
        } finally {
            pluginToken = null
        }
    }

    /** Stops the running plugin and the ones a Run All has not reached. */
    fun cancelPlugins() {
        pluginsStopped = true
        pluginToken?.let { JNIBridge.cancelToken(it) }
    }

    fun runPlugin(id: String) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: return@launch
            val target = _plugins.value.firstOrNull { it.manifest.id == id } ?: return@launch
            pluginsStopped = false
            _isRunningPlugins.value = true
            val report = runCancelable(b, target.rawJson)
            _plugins.value = _plugins.value.map {
                if (it.manifest.id == id) it.copy(lastReport = report) else it
            }
            _isRunningPlugins.value = false
        }
    }

    // Build diff: compare the open ELF against a second .so on disk. The
    // report is one page, so a large library can still be read.
    private val _buildDiff = MutableStateFlow<BuildDiffReport?>(null)
    val buildDiff: StateFlow<BuildDiffReport?> = _buildDiff.asStateFlow()

    private val _buildDiffLoading = MutableStateFlow(false)
    val buildDiffLoading: StateFlow<Boolean> = _buildDiffLoading.asStateFlow()

    private val _buildDiffError = MutableStateFlow<String?>(null)
    val buildDiffError: StateFlow<String?> = _buildDiffError.asStateFlow()

    private var buildDiffJob: Job? = null
    private var buildDiffToken: Long? = null

    /**
     * Compare the open library or bundle against [otherPath]. `limit` bounds the report rows
     * and `detailLimit` bounds the side-by-side listing per changed function;
     * both default to the engine's own page sizes.
     */
    fun compareBuilds(otherPath: String, limit: Int = 200, detailLimit: Int = 40) {
        clearBuildDiff()
        _buildDiffLoading.value = true
        // Only a bundle can be stopped halfway.
        val token = if (_bridge.value == null) JNIBridge.createToken("diff_builds") else 0L
        buildDiffToken = token
        buildDiffJob = viewModelScope.launch(nativeDispatcher) {
            val report = _bridge.value?.diffBuilds(otherPath, limit, detailLimit)
                ?: hermesBridge?.diffBuilds(otherPath, limit, detailLimit, token)
                ?: BuildDiffReport(error = "No file is open")
            // Replaced or closed while the engine was busy.
            ensureActive()
            // The open file is a cached copy, named by its content.
            val named = report.copy(new = report.new.copy(path = currentFileName.value))
            _buildDiff.value = named.takeIf { it.error == null }
            _buildDiffError.value = report.error
            _buildDiffLoading.value = false
        }
    }

    /** Drop the current report and stop any run behind it. */
    fun clearBuildDiff() {
        buildDiffToken?.let { JNIBridge.cancelToken(it) }
        buildDiffToken = null
        buildDiffJob?.cancel()
        buildDiffJob = null
        _buildDiff.value = null
        _buildDiffError.value = null
        _buildDiffLoading.value = false
    }

    /** What is running now, for the mark over the navigation and the notification. */
    val jobs: StateFlow<List<RunningJob>> by lazy {
        runningJobs(
            viewModelScope,
            listOf(
                codeExporter.state.map { state ->
                    (state.phase as? ExportPhase.Running)?.let { phase ->
                        RunningJob(
                            "Exporting code",
                            "${phase.progress.done} of ${phase.progress.total}  ${phase.progress.function}".trim(),
                            phase.progress.run { if (total > 0) done.toFloat() / total else null },
                            lasting = true,
                            cancel = codeExporter::cancel,
                            open = ::showCodeExport
                        )
                    }
                },
                codeSearch.state.map { state ->
                    RunningJob(
                        "Searching the code",
                        state.asked?.text.orEmpty(),
                        if (state.total > 0) state.searched.toFloat() / state.total else null,
                        lasting = true,
                        cancel = codeSearch::stop,
                        open = { showAnalysis(ANALYSIS_TAB_SEARCH) }
                    ).takeIf { state.running }
                },
                rebuilder.state.map { state ->
                    state?.working?.let { RunningJob("Rebuild App", it, lasting = true) }
                },
                _isRunningPlugins.map { on ->
                    RunningJob(
                        "Running plugins", lasting = true, cancel = ::cancelPlugins, open = { navigateTo(Screen.Plugins) }
                    ).takeIf { on }
                },
                functionIdentifier.state.map { state ->
                    RunningJob("Library Functions", cancel = functionIdentifier::hide, open = { functionIdentifier.show() })
                        .takeIf { state.visible && state.phase == IdentifyPhase.Searching }
                },
                insightJob(insights.callGraph, Tool.CallGraph),
                insightJob(insights.heatmap, Tool.StringHeat),
                insightJob(insights.clones, Tool.Clones),
                insightJob(insights.deobf, Tool.Deobfuscation),
                insightJob(flattening.scan, Tool.Deobfuscation),
                insightJob(flattening.function, Tool.Deobfuscation),
                insightJob(folding.scan, Tool.Deobfuscation),
                insightJob(folding.function, Tool.Deobfuscation),
                securityCheck.state.map { state ->
                    RunningJob("Security radar", open = { tools.open(Tool.Security) }).takeIf { state.loading }
                },
                _nativeLinksLoading.map { on ->
                    RunningJob("Native Links", open = { tools.open(Tool.NativeLinks) }).takeIf { on }
                },
                _buildDiffLoading.map { on ->
                    RunningJob("Compare Builds", open = { tools.open(Tool.CompareBuilds) }).takeIf { on }
                },
                combine(_decompileToken, _selectedSymbolName) { token, name ->
                    RunningJob("Decompiling", name, cancel = ::cancelDecompile, open = ::showDecompiler)
                        .takeIf { token != null }
                },
                _hermesDecompileToken.map { token ->
                    RunningJob("Decompiling", cancel = ::cancelHermesDecompile, open = ::showDecompiler)
                        .takeIf { token != null }
                },
                _emulationToken.map { token ->
                    RunningJob("Emulating", cancel = ::cancelEmulation, open = { showAnalysis(ANALYSIS_TAB_EMULATE) })
                        .takeIf { token != null }
                }
            )
        )
    }

    private fun <T : Any> insightJob(analysis: Analysis<T>, tool: Tool) = analysis.state.map { state ->
        RunningJob(tool.title, cancel = analysis::reset, open = { tools.open(tool) }).takeIf { state == Load.Busy }
    }

    private fun showAnalysis(tab: Int) {
        analysisSubTab.value = tab
        navigateTo(Screen.Analysis)
    }

    private fun showDecompiler() {
        codeSubTab.value = CODE_TAB_DECOMPILE
        showCode()
    }

    fun runAllEnabledPlugins() {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: return@launch
            pluginsStopped = false
            _isRunningPlugins.value = true
            val seen = HashSet<String>()
            val updated = _plugins.value.map { plugin ->
                if (plugin.enabled && !pluginsStopped) {
                    val report = runCancelable(b, plugin.rawJson)
                    // Cross-plugin dedupe: keep only the first report of an
                    // identical (address, rule, severity, patch) finding when
                    // several plugins surface the same thing.
                    val deduped = report.findings.filter { f ->
                        val key = "${f.rule_type}:${f.address}:${f.severity}:" +
                            (f.patch?.let { "${it.mode}=${it.value}@${it.offset}" } ?: "")
                        seen.add(key)
                    }
                    plugin.copy(
                        lastReport = if (deduped.size == report.findings.size) {
                            report
                        } else {
                            report.copy(findings = deduped, total_findings = deduped.size)
                        }
                    )
                } else {
                    plugin
                }
            }
            _plugins.value = updated
            _isRunningPlugins.value = false
        }
    }

    fun applyPluginPatch(address: Long, patch: PluginPatch, onComplete: (PatchResult) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) { onComplete(PatchResult(error = "No binary loaded")) }
                return@launch
            }
            val targetAddr = address + patch.offset
            val res = b.applyPluginPatch(targetAddr, patch.mode, patch.value)
            if (res.success) {
                _undoDepth.value = b.undoLen()
                recordJournal(targetAddr, "plugin", res.original_bytes.asBytes(), res.patched_bytes.asBytes())
            }
            // Confirm first, reload after: a finding in another function must not
            // cost a re-disassembly of the one on screen, and the gate skips it.
            launch(Dispatchers.Main) { onComplete(res) }
            if (res.success) {
                refreshAfterPatch(listOf(targetAddr until targetAddr + res.patched_bytes.size))
            }
        }
    }

    /**
     * Apply every finding's patch in one batch (the plugin already produced the
     * finding list). Runs sequentially on the single native thread; each patch
     * goes through the same validated path as a manual plugin patch, and the
     * native undo stack records all of them. Reports how many applied/skipped.
     */
    fun applyAllPluginPatches(
        findings: List<PluginFinding>,
        onComplete: (applied: Int, skipped: Int) -> Unit
    ) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) { onComplete(0, findings.size) }
                return@launch
            }
            var applied = 0
            var skipped = 0
            val touched = mutableListOf<LongRange>()
            for (f in findings) {
                val patch = f.patch ?: continue
                val targetAddr = f.address + patch.offset
                val res = b.applyPluginPatch(targetAddr, patch.mode, patch.value)
                if (res.success) {
                    recordJournal(targetAddr, "plugin", res.original_bytes.asBytes(), res.patched_bytes.asBytes())
                    touched += targetAddr until targetAddr + res.patched_bytes.size
                    applied++
                } else {
                    skipped++
                }
            }
            _undoDepth.value = b.undoLen()
            // Confirm first, reload after; the gate only re-reads the function on
            // screen when one of the applied ranges actually falls inside it.
            launch(Dispatchers.Main) { onComplete(applied, skipped) }
            refreshAfterPatch(touched)
        }
    }

    /**
     * Spread one seed patch across the binary (ExactClone = 1, Callers = 2).
     * Run with dryRun = true first to populate a review dialog; then call again
     * with dryRun = false for the confirmed subset (the native side re-applies
     * the seed at every matched address through the same validation gate).
     */
    fun propagatePatch(
        seedAddr: Long,
        mode: Int,
        patchMode: String,
        patchValue: String,
        dryRun: Boolean,
        onComplete: (PatchPropagationReport) -> Unit
    ) {
        viewModelScope.launch(nativeDispatcher) {
            val b = _bridge.value ?: run {
                launch(Dispatchers.Main) {
                    onComplete(PatchPropagationReport(error = "No binary loaded"))
                }
                return@launch
            }
            val report = b.propagatePatch(seedAddr, mode, patchMode, patchValue, dryRun)
            if (!dryRun && report.applied > 0) {
                for (e in report.entries) {
                    if (e.status == "applied") {
                        recordJournal(e.address, "propagate", e.original_bytes.asBytes(), e.patched_bytes.asBytes())
                    }
                }
            }
            launch(Dispatchers.Main) { onComplete(report) }
            if (!dryRun && report.applied > 0) {
                val touched = report.entries
                    .filter { it.status == "applied" }
                    .map { e -> e.address until e.address + e.patched_bytes.size }
                refreshAfterPatch(touched)
            }
        }
    }

    /** Writes this library's signature file into Download/. */
    fun exportSignatures(context: Context, onResult: (SaveOutcome) -> Unit) {
        viewModelScope.launch(nativeDispatcher) {
            val outcome = try {
                val json = checkNotNull(_bridge.value) { "No library is open" }.analyze("signatures", "{}", 0)
                analysisReply<com.google.gson.JsonObject>(json, com.google.gson.JsonObject::class.java)
                val name = currentFileName.value.substringBeforeLast('.').ifEmpty { "lib" }
                SaveOutcome.Public(
                    BinaryExport.toDownloads(context, "elftrace_$name.sig.json", json.toByteArray())
                )
            } catch (_: Exception) {
                SaveOutcome.Failed
            }
            launch(Dispatchers.Main) { onResult(outcome) }
        }
    }

    /**
     * Looks this library's functions up in [uri], a signature file.
     * [functionIdentifier] shows the matches, and names nothing until asked.
     */
    fun applySignatureFile(context: Context, uri: Uri, onError: (String) -> Unit) {
        viewModelScope.launch {
            try {
                val picked = withContext(Dispatchers.IO) {
                    val name = InputCache.displayName(context, uri, "signatures.sig.json")
                    val input = context.contentResolver.openInputStream(uri) ?: throw IOException("Cannot read the file")
                    input.use { readSignatures(name, it) }
                }
                functionIdentifier.show(picked)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                onError(e.message ?: "Cannot read the signature file")
            }
        }
    }

    /** The current analysis as a Markdown report, written into Download/. */
    fun exportAnalysisReport(context: Context, onResult: (SaveOutcome) -> Unit) =
        exportReport(context, "md", ::markdownReport, onResult)

    /** The same report as standalone HTML. */
    fun exportAnalysisReportHtml(context: Context, onResult: (SaveOutcome) -> Unit) =
        exportReport(context, "html", ::htmlReport, onResult)

    private fun exportReport(
        context: Context,
        extension: String,
        write: (ReportData) -> String,
        onResult: (SaveOutcome) -> Unit
    ) {
        viewModelScope.launch(nativeDispatcher) {
            val outcome = try {
                SaveOutcome.Public(
                    BinaryExport.toDownloads(
                        context,
                        "elftrace_report_${System.currentTimeMillis()}.$extension",
                        write(reportData()).toByteArray()
                    )
                )
            } catch (_: Exception) {
                SaveOutcome.Failed
            }
            launch(Dispatchers.Main) { onResult(outcome) }
        }
    }

    /** Runs on [nativeDispatcher]: the radar and the journal are read if no screen has yet. */
    private suspend fun reportData(): ReportData {
        val radar = insights.radar.value ?: _bridge.value?.let { bridge ->
            runCatching {
                analysisReply<RadarReport>(bridge.analyze("radar", "{}", 0), RadarReport::class.java)
            }.getOrNull()
        }
        val journal = if (sessionKey.isEmpty()) {
            emptyList()
        } else {
            store.journal(sessionKey).map { JournalRow(it.address, it.kind, it.original, it.patched, it.created) }
        }
        return ReportData(
            fileName = currentFileName.value.ifEmpty { "unknown" },
            version = BuildConfig.VERSION_NAME,
            generated = java.util.Date().toString(),
            info = _elfInfo.value,
            radar = radar,
            findings = _plugins.value.flatMap { plugin ->
                plugin.lastReport?.findings.orEmpty().map { plugin.manifest.name to it }
            },
            journal = journal
        )
    }
}

/**
 * The function record for [id]: the loaded Files page when it is there,
 * otherwise the native lookup by [name]. A string xref can name any of the
 * bundle's tens of thousands of functions while [page] holds only the first
 * [ELFTraceViewModel.HERMES_FUNCTION_PAGE], so a page-only lookup leaves
 * `func_25350` — and every other function past the cut — without a record,
 * which is what blanked the Code header and the Hex tab on the jump.
 *
 * [lookup] is the native name search; it returns null when no record matches.
 */
internal fun resolveHermesFunction(
    id: Int,
    name: String?,
    page: List<HermesFunction>,
    lookup: (String) -> HermesFunction?
): HermesFunction? {
    page.firstOrNull { it.id == id }?.let { return it }
    val needle = name?.trim().orEmpty()
    if (needle.isEmpty()) return null
    return lookup(needle)?.takeIf { it.id == id }
}

/**
 * Identity and body extent of a function whose list record is not loaded. The
 * row offsets are relative to the body, so the last row closes the extent; the
 * Hex tab reads up to that many bytes.
 */
internal fun hermesFunctionFromDisassembly(dis: HermesDisassembly): HermesFunction = HermesFunction(
    id = dis.id,
    name = dis.name,
    offset = dis.baseOffset,
    size = dis.rows.lastOrNull()?.let { it.offset + it.size } ?: 0L
)

/**
 * Cache file for a package picked through SAF: keyed on the document URI and
 * the file name, so a second pick of a different APK never reuses the copy
 * left by the first.
 */
internal fun apkCacheName(uri: String, label: String): String {
    val digest = MessageDigest.getInstance("SHA-256")
        .digest("$uri\u0000$label".toByteArray(Charsets.UTF_8))
        .joinToString("") { byte -> "%02x".format(byte) }
        .take(24)
    return "apk_$digest.apk"
}

/** Android moves an app's files when it is installed again; their names stay. */
/**
 * Where a DEX of the package screen lives: with one file its name is the
 * member (`classes2.dex`, or `split.apk!/classes.dex` in a bundle); with
 * several it starts with the file's name.
 */
internal fun dexMember(dex: String, apks: List<File>): PackageMember {
    if (apks.size == 1) return PackageMember(apks.single().path, dex)
    val file = dex.substringBefore("!/")
    val apk = apks.firstOrNull { it.name == file } ?: throw IOException("The package no longer has $file")
    return PackageMember(apk.path, dex.substringAfter("!/"))
}

internal fun currentPath(apk: String?, paths: List<String>): String? =
    if (apk == null) paths.firstOrNull() else paths.find { it == apk } ?: paths.find { File(it).name == File(apk).name }

private fun safeFilePart(text: String) = text.replace(Regex("[^A-Za-z0-9._-]"), "_")

/**
 * The cache name of a library taken out of a package. It names the package
 * too: many apps ship a `libflutter.so`, and "already open" compares paths.
 */
internal fun linkedLibraryName(sourceKey: String, library: String, abi: String): String {
    val digest = java.security.MessageDigest.getInstance("SHA-256").digest(sourceKey.toByteArray())
    val id = digest.take(8).joinToString("") { "%02x".format(it) }
    return "link_${id}_${safeFilePart(library)}_${safeFilePart(abi)}.so"
}

/** `quickPatch` type of a NOP, as in `patchPresetsFor`. */
private const val NOP_PATCH = 1

/** Largest crash report read from a file, as much as the engine reads. */
private const val CRASH_FILE_LIMIT = 4 * 1024 * 1024
