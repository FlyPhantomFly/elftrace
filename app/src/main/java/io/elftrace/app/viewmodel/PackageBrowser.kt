package io.elftrace.app.viewmodel

import io.elftrace.app.core.DexPage
import io.elftrace.app.core.DexTarget
import io.elftrace.app.core.Messages
import io.elftrace.app.core.PackageEngine
import io.elftrace.app.core.models.DexClass
import io.elftrace.app.core.models.DexCode
import io.elftrace.app.core.models.DexEdit
import io.elftrace.app.core.models.DexEditPreview
import io.elftrace.app.core.models.DexReference
import io.elftrace.app.core.models.DexString
import io.elftrace.app.core.models.PackageComponent
import io.elftrace.app.core.models.PackageResource
import io.elftrace.app.core.models.PackageSummary
import io.elftrace.app.core.models.mergePackageSummaries
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

enum class PackageTab { Overview, Classes, Strings, Uses, Components, Resources }

/** Where the user is inside the package screen. */
sealed interface PackagePlace {
    val tab: PackageTab

    data class Root(override val tab: PackageTab) : PackagePlace

    data class ClassPage(val descriptor: String) : PackagePlace {
        override val tab get() = PackageTab.Classes
    }

    /** [offset] is the instruction a reference pointed at. */
    data class MethodPage(
        val descriptor: String,
        val name: String,
        val signature: String,
        val offset: Int? = null
    ) : PackagePlace {
        override val tab get() = PackageTab.Classes
    }

    /** The Uses tab showing one search. */
    data class UsesPage(val query: UsesQuery) : PackagePlace {
        override val tab get() = PackageTab.Uses
    }
}

/** A search for the instructions that use something. */
data class UsesQuery(val target: DexTarget, val exact: Boolean)

/** An edit being looked at before it is kept. */
data class EditDraft(val edit: DexEdit, val preview: Loadable<DexEditPreview> = Loadable(loading = true))

/** Rows fetched so far. [total] is -1 while it is unknown. */
data class PagedRows<T>(
    val rows: List<T> = emptyList(),
    val total: Int = -1,
    val more: Boolean = false,
    val loading: Boolean = false,
    val error: String? = null
)

data class Loadable<T>(
    val value: T? = null,
    val loading: Boolean = false,
    val error: String? = null
)

data class PackageUiState(
    val label: String = "",
    val open: Boolean = false,
    /** Never empty; the last entry is on screen. */
    val history: List<PackagePlace> = listOf(PackagePlace.Root(PackageTab.Overview)),
    val overview: Loadable<PackageSummary> = Loadable(),
    val classFilter: String = "",
    val classes: PagedRows<DexClass> = PagedRows(),
    val classDetail: Loadable<DexClass> = Loadable(),
    val code: Loadable<DexCode> = Loadable(),
    val stringFilter: String = "",
    val strings: PagedRows<DexString> = PagedRows(),
    /** The search [uses] holds the answer to. */
    val usesQuery: UsesQuery? = null,
    val uses: PagedRows<DexReference> = PagedRows(),
    val components: Loadable<List<PackageComponent>> = Loadable(),
    val resourceFilter: String = "",
    /** The one type to list, or null for all of them. */
    val resourceType: String? = null,
    /** Named resources by type. */
    val resourceTypes: Map<String, Int> = emptyMap(),
    val resources: PagedRows<PackageResource> = PagedRows(),
    /** Changes to the bytecode, for Rebuild App. The workspace keeps them. */
    val edits: List<DexEdit> = emptyList(),
    /** Kept changes that belong to another version of this app, so they are not in [edits]. */
    val otherEdits: Int = 0,
    val draft: EditDraft? = null
) {
    val place: PackagePlace get() = history.last()
}

/**
 * State of the package screen: what is loaded, and where the user is.
 *
 * Every question runs on [io] with a cancellation token, so typing another
 * letter or leaving a page stops the search that is still running. The DEX
 * files are unpacked when the first page needs them and dropped when the
 * screen closes: a large app's bytecode is a few hundred megabytes.
 */
class PackageBrowser(
    private val scope: CoroutineScope,
    private val engine: PackageEngine,
    private val io: CoroutineDispatcher,
    /** Where edits outlive the screen; null keeps them only as long as the package is open. */
    private val kept: DexEdits? = null,
    /** [kept] changed, so a list made from it is out of date. */
    private val editsSaved: suspend () -> Unit = {},
    /** Real file paths of a package, base first; it may copy, so it runs on [io]. */
    private val paths: (ApkSource) -> List<String>
) {
    private val _state = MutableStateFlow(PackageUiState())
    val state: StateFlow<PackageUiState> = _state.asStateFlow()

    private var source: ApkSource? = null

    /** The package on the screen, for a rebuild to check it is still the one. */
    val sourceKey: String? get() = source?.key

    /** What is running, by slot: a new question replaces the last in its slot. */
    private val running = mutableMapOf<Slot, Running>()

    /**
     * The unpacked package. It outlives the question that asked for it first,
     * so typing does not restart the unpacking, and it lives outside [scope]:
     * a session that opens after the screen is gone still has to be closed.
     */
    private var session: Session? = null
    private val sessionScope = CoroutineScope(SupervisorJob() + io)

    private class Session(val opened: Deferred<Result<Long>>, val token: Long)

    private enum class Slot { Overview, Classes, ClassDetail, Code, Strings, Uses, Components, Resources, Edit, Restore }
    private class Running(val job: Job, val token: Long)

    /** What the workspace knows about the package on screen, once an edit needs it. */
    private var ledger: Ledger? = null

    private class Ledger(val app: EditedApp, val hashes: Map<String, String>, val others: List<KeptDexEdit>)

    /** Edits are written in the order they were made. */
    private val writing = Mutex()

    /** A new package (or none) replaces everything on the screen. */
    fun setSource(next: ApkSource?) {
        if (next?.key == source?.key) return
        reset()
        ledger = null
        source = next
        _state.value = PackageUiState(label = next?.label.orEmpty())
    }

    fun open() {
        if (source == null) return
        _state.update { it.copy(open = true) }
        if (_state.value.overview.value == null) loadOverview()
        restoreEdits()
        loadPlace()
    }

    /** Leaves the screen and frees the bytecode; the place is kept. */
    fun close() {
        _state.update { it.copy(open = false) }
        Slot.entries.filter { it != Slot.Overview }.forEach(::stop)
        // What was stopped half way must load again, not show a spinner.
        _state.update {
            it.copy(
                classes = it.classes.settled(),
                strings = it.strings.settled(),
                uses = it.uses.settled(),
                classDetail = it.classDetail.settled(),
                code = it.code.settled(),
                components = it.components.settled(),
                resources = it.resources.settled()
            )
        }
        releaseSession()
    }

    /** For the owner's teardown, when no coroutine of [scope] will run again. */
    fun reset() {
        Slot.entries.forEach(::stop)
        releaseSession()
    }

    /** Shows what [edit] would change; [keepEdit] then keeps it. */
    fun previewEdit(edit: DexEdit) {
        _state.update { it.copy(draft = EditDraft(edit)) }
        start(Slot.Edit, failed = { error -> copy(draft = draft?.copy(preview = Loadable(error = error))) }) { token ->
            val session = session()
            val preview = withContext(io) { engine.previewEdit(session, edit, token) }
            // Keeping it must not have to wait, or fail, for these.
            ledger(token)
            _state.update { state ->
                if (state.draft?.edit == edit) state.copy(draft = EditDraft(edit, Loadable(preview))) else state
            }
        }
    }

    /** Keeps the edit on screen; one that changes the same instruction replaces it. */
    fun keepEdit() {
        val draft = _state.value.draft?.takeIf { it.preview.value != null } ?: return
        val edit = draft.edit
        _state.update { state ->
            state.copy(edits = state.edits.filterNot { it.sameSpot(edit) } + edit, draft = null)
        }
        saveEdits()
    }

    fun cancelEdit() {
        stop(Slot.Edit)
        _state.update { it.copy(draft = null) }
    }

    fun removeEdit(edit: DexEdit) {
        _state.update { it.copy(edits = it.edits - edit) }
        saveEdits()
    }

    /** The workspace's edits for [key] were changed elsewhere, by an import or by clearing them. */
    fun editsChanged(key: String) {
        if (ledger?.app?.key?.let { it != key } == true) return
        stop(Slot.Restore)
        ledger = null
        _state.update { it.copy(edits = emptyList(), otherEdits = 0) }
        if (_state.value.open) restoreEdits()
    }

    /**
     * Brings back the edits kept for this package. The code is unpacked only
     * when there are some: that takes seconds on a large app.
     */
    private fun restoreEdits() {
        val kept = kept ?: return
        if (ledger != null || source == null) return
        // An error shows when an edit is previewed; the package reads fine without.
        start(Slot.Restore, failed = { this }) { token ->
            val name = packageName()
            if (name.isEmpty() || withContext(io) { kept.load(DexEdits.keyOf(name)) }.isNotEmpty()) ledger(token)
        }
    }

    /** The package name, or nothing for code without one. */
    private suspend fun packageName(): String {
        val from = source ?: error("No package is open")
        from.packageName?.let { return it }
        val summary = _state.value.overview.value ?: withContext(io) { engine.summary(paths(from).first()) }
        return summary.packageName.orEmpty()
    }

    /** Reads the kept edits once and shows those made to the code that is here now. */
    private suspend fun ledger(token: Long): Ledger? {
        val kept = kept ?: return null
        ledger?.let { return it }
        val from = source ?: error("No package is open")
        val name = packageName()
        val session = session()
        val found = withContext(io) {
            val hashes = engine.hashes(session, token)
            val key = if (name.isEmpty()) DexEdits.keyOf(hashes.values) else DexEdits.keyOf(name)
            hashes to (EditedApp(key, name, from.label) to kept.load(key))
        }
        // Another question may have been here first.
        ledger?.let { return it }
        val (hashes, stored) = found
        val (app, rows) = stored
        val (mine, others) = rows.partition { it.dexSha256 in hashes.values }
        return Ledger(app, hashes, others).also { fresh ->
            ledger = fresh
            _state.update { state ->
                state.copy(
                    edits = mine.map { row ->
                        // A split's file name can differ from one install to the next.
                        val dex = row.edit.dex.takeIf { hashes[it] == row.dexSha256 }
                            ?: hashes.entries.first { it.value == row.dexSha256 }.key
                        row.edit.copy(dex = dex)
                    },
                    otherEdits = others.size
                )
            }
        }
    }

    private fun saveEdits() {
        val kept = kept ?: return
        val ledger = ledger ?: return
        val rows = ledger.others + _state.value.edits.map { KeptDexEdit(it, ledger.hashes.getValue(it.dex)) }
        // Not in a slot: opening another package must not lose what was just kept.
        scope.launch {
            try {
                writing.withLock { withContext(io) { kept.save(ledger.app, rows) } }
                editsSaved()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Messages.show("The change could not be saved: ${e.message}")
            }
        }
    }

    /** Writes each changed DEX into [dir], DEX name to file, for a rebuild. */
    suspend fun writeEdits(dir: String, edits: List<DexEdit>): io.elftrace.app.core.DexWriteFiles {
        val session = session()
        val token = engine.newToken()
        return withContext(io) { engine.writeEdits(session, edits, dir, token) }
    }

    /** One step back; false when that leaves the package screen. */
    fun back(): Boolean {
        val history = _state.value.history
        if (history.size == 1) {
            close()
            return false
        }
        _state.update { it.copy(history = history.dropLast(1)) }
        loadPlace()
        return true
    }

    /** A tab chosen by hand starts over; only links are worth walking back. */
    fun selectTab(tab: PackageTab) {
        _state.update { it.copy(history = listOf(PackagePlace.Root(tab))) }
        loadPlace()
    }

    fun openClass(descriptor: String) = go(PackagePlace.ClassPage(descriptor))

    fun openMethod(descriptor: String, name: String, signature: String, offset: Int? = null) =
        go(PackagePlace.MethodPage(descriptor, name, signature, offset))

    fun findUses(target: DexTarget, exact: Boolean = true) {
        val place = PackagePlace.UsesPage(UsesQuery(target, exact))
        // A second search from the search field replaces the first.
        if (_state.value.place.tab == PackageTab.Uses) {
            _state.update { it.copy(history = it.history.dropLast(1) + place) }
            loadPlace()
        } else {
            go(place)
        }
    }

    fun setClassFilter(text: String) {
        _state.update { it.copy(classFilter = text) }
        loadClasses(more = false, wait = TYPING_MS)
    }

    fun setStringFilter(text: String) {
        _state.update { it.copy(stringFilter = text) }
        loadStrings(more = false, wait = TYPING_MS)
    }

    fun setResourceFilter(text: String) {
        _state.update { it.copy(resourceFilter = text) }
        loadResources(more = false, wait = TYPING_MS)
    }

    fun setResourceType(type: String?) {
        _state.update { it.copy(resourceType = type) }
        loadResources(more = false)
    }

    /** The list on screen was scrolled to its end. */
    fun loadMore() {
        val state = _state.value
        when (state.place) {
            is PackagePlace.MethodPage -> if (state.code.value?.truncated == true) loadCode(more = true)
            is PackagePlace.ClassPage -> Unit
            is PackagePlace.UsesPage -> if (state.uses.more) loadUses(more = true)
            is PackagePlace.Root -> when (state.place.tab) {
                PackageTab.Classes -> if (state.classes.more) loadClasses(more = true)
                PackageTab.Strings -> if (state.strings.more) loadStrings(more = true)
                PackageTab.Uses -> if (state.uses.more) loadUses(more = true)
                PackageTab.Resources -> if (state.resources.more) loadResources(more = true)
                PackageTab.Overview, PackageTab.Components -> Unit
            }
        }
    }

    /** Ask again after an error. */
    fun retry() {
        val place = _state.value.place
        when {
            place is PackagePlace.ClassPage -> loadClass(place)
            place is PackagePlace.MethodPage -> loadCode(more = false)
            place.tab == PackageTab.Overview -> loadOverview()
            place.tab == PackageTab.Classes -> loadClasses(more = false)
            place.tab == PackageTab.Strings -> loadStrings(more = false)
            place.tab == PackageTab.Components -> loadComponents()
            place.tab == PackageTab.Resources -> loadResources(more = false)
            else -> loadUses(more = false)
        }
    }

    private fun go(place: PackagePlace) {
        if (_state.value.place == place) return
        _state.update { it.copy(history = (it.history + place).takeLast(MAX_HISTORY)) }
        loadPlace()
    }

    /** Loads what the current place shows, unless it is there already. */
    private fun loadPlace() {
        val state = _state.value
        when (val place = state.place) {
            is PackagePlace.ClassPage ->
                if (state.classDetail.value?.descriptor != place.descriptor) loadClass(place)
            is PackagePlace.MethodPage -> {
                val code = state.code.value
                if (code?.descriptor != place.descriptor ||
                    code.name != place.name ||
                    code.signature != place.signature
                ) {
                    loadCode(more = false)
                }
            }
            is PackagePlace.UsesPage -> if (state.usesQuery != place.query || state.uses.unasked) {
                _state.update { it.copy(usesQuery = place.query) }
                loadUses(more = false)
            }
            is PackagePlace.Root -> when (place.tab) {
                PackageTab.Classes -> if (state.classes.unasked) loadClasses(more = false)
                PackageTab.Strings -> if (state.strings.unasked) loadStrings(more = false)
                PackageTab.Components -> with(state.components) {
                    if (value == null && !loading && error == null) loadComponents()
                }
                PackageTab.Resources -> if (state.resources.unasked) loadResources(more = false)
                else -> Unit
            }
        }
    }

    private fun loadOverview() {
        val from = source ?: return
        _state.update { it.copy(overview = Loadable(loading = true)) }
        start(Slot.Overview, failed = { error -> copy(overview = Loadable(error = error)) }) {
            val summary = withContext(io) {
                val found = paths(from).ifEmpty { error("Could not read ${from.label}") }
                mergePackageSummaries(found.map(engine::summary))
            }
            _state.update { it.copy(overview = Loadable(summary)) }
        }
    }

    private fun loadComponents() {
        val from = source ?: return
        _state.update { it.copy(components = Loadable(loading = true)) }
        start(Slot.Components, failed = { error -> copy(components = Loadable(error = error)) }) {
            val found = withContext(io) {
                val read = paths(from).ifEmpty { error("Could not read ${from.label}") }
                    .map { runCatching { engine.components(it) } }
                // A split can come without a readable manifest; the app cannot.
                if (read.none { it.isSuccess }) read.first().getOrThrow()
                read.flatMap { it.getOrDefault(emptyList()) }.distinctBy { it.kind to it.name }
            }
            _state.update { it.copy(components = Loadable(found)) }
        }
    }

    private fun loadClass(place: PackagePlace.ClassPage) {
        _state.update { it.copy(classDetail = Loadable(loading = true)) }
        start(Slot.ClassDetail, failed = { error -> copy(classDetail = Loadable(error = error)) }) { token ->
            val session = session()
            val found = withContext(io) { engine.classDetail(session, place.descriptor, token) }
            _state.update { it.copy(classDetail = Loadable(found)) }
        }
    }

    private fun loadCode(more: Boolean) {
        val place = _state.value.place as? PackagePlace.MethodPage ?: return
        val before = _state.value.code.value.takeIf { more }
        _state.update { it.copy(code = Loadable(before, loading = true)) }
        start(Slot.Code, failed = { error -> copy(code = Loadable(before, error = error)) }) { token ->
            val session = session()
            val page = { from: Int ->
                engine.code(session, place.descriptor, place.name, place.signature, from, token)
            }
            val found = withContext(io) {
                val shown = before?.instructions.orEmpty()
                var code = page(shown.size)
                code = code.copy(instructions = shown + code.instructions)
                // A use far into a long method has to be there when it opens.
                val wanted = if (more) 0 else place.offset ?: 0
                while (code.truncated && code.instructions.last().offset < wanted) {
                    val next = page(code.instructions.size)
                    code = next.copy(instructions = code.instructions + next.instructions)
                }
                code
            }
            _state.update { it.copy(code = Loadable(found)) }
        }
    }

    private fun loadClasses(more: Boolean, wait: Long = 0) = loadRows(
        Slot.Classes, more, wait,
        read = { it.classes },
        write = { copy(classes = it) }
    ) { offset, token ->
        val session = session()
        withContext(io) { engine.classes(session, _state.value.classFilter.trim(), offset, token) }
    }

    private fun loadStrings(more: Boolean, wait: Long = 0) = loadRows(
        Slot.Strings, more, wait,
        read = { it.strings },
        write = { copy(strings = it) }
    ) { offset, token ->
        val session = session()
        withContext(io) { engine.strings(session, _state.value.stringFilter, offset, token) }
    }

    /** The resource table is read from the package itself, not from its bytecode. */
    private fun loadResources(more: Boolean, wait: Long = 0) = loadRows(
        Slot.Resources, more, wait,
        read = { it.resources },
        write = { copy(resources = it) }
    ) { offset, _ ->
        val from = source ?: error("No package is open")
        val now = _state.value
        val page = withContext(io) {
            engine.resources(paths(from), now.resourceFilter.trim(), now.resourceType, offset)
        }
        _state.update { it.copy(resourceTypes = page.types) }
        page.rows
    }

    private fun loadUses(more: Boolean) {
        val query = _state.value.usesQuery ?: return
        loadRows(
            Slot.Uses, more, wait = 0,
            read = { it.uses },
            write = { copy(uses = it) }
        ) { offset, token ->
            val session = session()
            withContext(io) { engine.uses(session, query.target, query.exact, offset, token) }
        }
    }

    private fun <T> loadRows(
        slot: Slot,
        more: Boolean,
        wait: Long,
        read: (PackageUiState) -> PagedRows<T>,
        write: PackageUiState.(PagedRows<T>) -> PackageUiState,
        /** Runs on the main thread; the engine call inside goes to [io]. */
        fetch: suspend (offset: Int, token: Long) -> DexPage<T>
    ) {
        val now = read(_state.value)
        if (more && now.loading) return
        // The old rows stay while a filter is typed; swapping them for a
        // spinner on every letter makes the list flash.
        _state.update { it.write(now.copy(loading = true, error = null)) }
        val before = if (more) now.rows else emptyList()
        start(slot, failed = { error -> write(PagedRows(before, error = error)) }) { token ->
            delay(wait)
            val page = fetch(before.size, token)
            _state.update { it.write(PagedRows(before + page.rows, page.total, page.more)) }
        }
    }

    /**
     * Runs [work] in [slot], replacing what runs there. The result of replaced
     * work is dropped: the engine stops at its token, and `withContext` does
     * not hand a canceled coroutine a value to write.
     */
    private fun start(
        slot: Slot,
        failed: PackageUiState.(String) -> PackageUiState,
        work: suspend (token: Long) -> Unit
    ) {
        stop(slot)
        val token = engine.newToken()
        val job = scope.launch {
            try {
                work(token)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _state.update { it.failed(e.message ?: "The package could not be read") }
            }
        }
        running[slot] = Running(job, token)
    }

    private fun stop(slot: Slot) {
        running.remove(slot)?.let {
            engine.cancel(it.token)
            it.job.cancel()
        }
    }

    /** The unpacked package, opening it on the first question. */
    private suspend fun session(): Long {
        val from = source ?: error("No package is open")
        val current = session ?: run {
            val token = engine.newToken()
            val opened = sessionScope.async { runCatching { engine.open(paths(from), token) } }
            Session(opened, token).also { session = it }
        }
        return current.opened.await().getOrElse { failure ->
            // The next question tries again.
            if (session === current) session = null
            throw failure
        }
    }

    private fun releaseSession() {
        val old = session ?: return
        session = null
        engine.cancel(old.token)
        sessionScope.launch { old.opened.await().onSuccess(engine::close) }
    }

    private companion object {
        const val TYPING_MS = 250L
        const val MAX_HISTORY = 50
    }
}

/** Nothing was fetched and nothing is on its way. */
private val PagedRows<*>.unasked: Boolean
    get() = total < 0 && rows.isEmpty() && !loading && error == null && !more

private fun <T> Loadable<T>.settled(): Loadable<T> = if (loading) Loadable() else this

private fun <T> PagedRows<T>.settled(): PagedRows<T> = if (loading) PagedRows() else this
