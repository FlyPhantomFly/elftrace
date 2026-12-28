package io.elftrace.app.viewmodel

import com.google.gson.Gson
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.reflect.TypeToken
import io.elftrace.app.core.models.CallGraph
import io.elftrace.app.core.models.CloneGroup
import io.elftrace.app.core.models.DecodeReply
import io.elftrace.app.core.models.DeobfReport
import io.elftrace.app.core.models.FullListing
import io.elftrace.app.core.models.RadarReport
import io.elftrace.app.core.models.StringHeat
import java.lang.reflect.Type
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The engine's half of the whole-library analyses, so their state can be tested on the JVM. */
interface AnalysisEngine {
    /** The engine's reply for [kind]; `{"error": ".."}` when it failed. */
    fun analyze(kind: String, args: String, token: Long): String

    /** Replaces the instructions at [addresses] with NOPs, and returns those it did. */
    suspend fun nop(addresses: List<Long>): List<Long>
    fun newToken(kind: String): Long
    fun cancel(token: Long)
}

sealed interface Load<out T> {
    data object Idle : Load<Nothing>
    data object Busy : Load<Nothing>
    data class Done<T>(val value: T) : Load<T>
    data class Failed(val message: String) : Load<Nothing>
}

/** What an analysis returned, or the reason it gave none, as an exception. */
internal fun <T> analysisReply(json: String, type: Type): T {
    val element = JsonParser.parseString(json)
    val error = (element as? JsonObject)?.get("error")?.takeIf { it.isJsonPrimitive }?.asString
    check(error == null) { error.orEmpty() }
    return checkNotNull(Gson().fromJson<T>(element, type)) { "The engine gave no answer" }
}

/** One analysis: its state, and the call that fills it. Use it from the main thread. */
class Analysis<T : Any> internal constructor(
    private val scope: CoroutineScope,
    private val engine: AnalysisEngine,
    private val io: CoroutineDispatcher,
    private val kind: String,
    private val type: Type
) {
    private val _state = MutableStateFlow<Load<T>>(Load.Idle)
    val state: StateFlow<Load<T>> = _state.asStateFlow()
    private var job: Job? = null
    private var token: Long? = null

    /** The answer, when there is one. */
    val value: T? get() = (_state.value as? Load.Done)?.value

    /** Asks unless an answer is there or on its way. */
    fun load(args: String = "{}") {
        if (_state.value !is Load.Done && _state.value != Load.Busy) run(args)
    }

    /**
     * Asks, dropping a question still running. With [keep], an answer already
     * there stays until the new one arrives. [then] sees the new answer.
     */
    fun run(args: String = "{}", keep: Boolean = false, then: suspend (T) -> Unit = {}) {
        stop()
        val current = engine.newToken(kind)
        token = current
        if (!keep || _state.value !is Load.Done) _state.value = Load.Busy
        job = scope.launch {
            val result: Load<T> = try {
                withContext(io) { Load.Done(analysisReply<T>(engine.analyze(kind, args, current), type)) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Load.Failed(e.message ?: "The reply could not be read")
            }
            if (token != current) return@launch
            token = null
            _state.value = result
            if (result is Load.Done) then(result.value)
        }
    }

    fun reset() {
        stop()
        _state.value = Load.Idle
    }

    private fun stop() {
        token?.let(engine::cancel)
        token = null
        job?.cancel()
        job = null
    }
}

/**
 * The whole-library analyses of the open ELF file: the listing, call graph,
 * anti-analysis radar, clones, string heatmap and deobfuscation scan, and the
 * string decoder, which needs no file.
 */
class Insights(private val scope: CoroutineScope, private val engine: AnalysisEngine, private val io: CoroutineDispatcher) {
    private fun <T : Any> analysis(kind: String, type: Type) = Analysis<T>(scope, engine, io, kind, type)

    val listing = analysis<FullListing>("listing", FullListing::class.java)
    val callGraph = analysis<CallGraph>("call_graph", CallGraph::class.java)
    val radar = analysis<RadarReport>("radar", RadarReport::class.java)
    val clones = analysis<List<CloneGroup>>("clones", object : TypeToken<List<CloneGroup>>() {}.type)
    val heatmap = analysis<StringHeat>("heatmap", StringHeat::class.java)
    val deobf = analysis<DeobfReport>("deobf", DeobfReport::class.java)
    val decoder = analysis<DecodeReply>("decode", DecodeReply::class.java)

    // The listing is shown a page at a time.
    private val _listingFrom = MutableStateFlow(0L)

    /** The address the shown page starts at; 0 is the start of the image. */
    val listingFrom: StateFlow<Long> = _listingFrom.asStateFlow()
    private val _listingHistory = MutableStateFlow<List<Long>>(emptyList())

    /** Where the pages before this one started, oldest first. */
    val listingHistory: StateFlow<List<Long>> = _listingHistory.asStateFlow()

    private val _patched = MutableStateFlow<Set<Long>>(emptySet())

    /** Findings of the deobfuscation scan that were patched since it ran. */
    val patched: StateFlow<Set<Long>> = _patched.asStateFlow()
    private val _deobfStale = MutableStateFlow(false)

    /** The code changed, other than by patching findings, since the scan ran. */
    val deobfStale: StateFlow<Boolean> = _deobfStale.asStateFlow()

    /** Above 0 while this class patches: those changes are already shown. */
    private var patching = 0

    fun loadListing() = listing.load(listingArgs(_listingFrom.value))

    /** Shows the page starting at [from], and remembers this one for [previousListing]. */
    fun openListing(from: Long) {
        if (from == _listingFrom.value && listing.state.value is Load.Done) return
        _listingHistory.update { (it + _listingFrom.value).takeLast(HISTORY) }
        _listingFrom.value = from
        listing.run(listingArgs(from))
    }

    fun previousListing() {
        val from = _listingHistory.value.lastOrNull() ?: return
        _listingHistory.update { it.dropLast(1) }
        _listingFrom.value = from
        listing.run(listingArgs(from))
    }

    private fun listingArgs(from: Long) = """{"from":$from,"max_rows":$PAGE_ROWS}"""

    fun loadCallGraph() = callGraph.load("""{"max_edges":$MAX_EDGES}""")

    /** Scans the library; with [autoPatch] the findings that are safe to skip are then patched. */
    fun scanDeobf(autoPatch: Boolean) {
        _patched.value = emptySet()
        _deobfStale.value = false
        deobf.run("""{"emulate":true}""") { report ->
            if (autoPatch) patch(report.patterns.filter { it.safe }.map { it.address }.take(AUTO_PATCHES))
        }
    }

    /** Replaces findings with NOPs; [done] gets how many were. */
    fun patchFindings(addresses: List<Long>, done: (Int) -> Unit = {}) {
        scope.launch { done(patch(addresses).size) }
    }

    private suspend fun patch(addresses: List<Long>): List<Long> {
        val wanted = addresses.distinct().filter { it !in _patched.value }
        if (wanted.isEmpty()) return emptyList()
        patching++
        return try {
            val done = engine.nop(wanted)
            _patched.update { it + done }
            done
        } finally {
            patching--
        }
    }

    /** The patch at [address] was taken back. */
    fun undone(address: Long) = _patched.update { it - address }

    /** The bytes or names changed: what was computed from them is asked again. */
    fun codeChanged() {
        if (patching == 0 && deobf.state.value != Load.Idle) _deobfStale.value = true
        // The page on screen stays until its replacement arrives.
        if (listing.state.value != Load.Idle) listing.run(listingArgs(_listingFrom.value), keep = true)
        callGraph.reset()
        radar.reset()
        clones.reset()
        heatmap.reset()
    }

    /** The file is closed: nothing of it may reach the next one. */
    fun close() {
        listOf(listing, callGraph, radar, clones, heatmap, deobf).forEach { it.reset() }
        _listingFrom.value = 0
        _listingHistory.value = emptyList()
        _patched.value = emptySet()
        _deobfStale.value = false
    }

    companion object {
        const val PAGE_ROWS = 4000
        private const val MAX_EDGES = 20_000
        private const val HISTORY = 64
        private const val AUTO_PATCHES = 40
    }
}
