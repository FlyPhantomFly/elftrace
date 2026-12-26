package io.elftrace.app.viewmodel

import io.elftrace.app.core.db.BookmarkRecord
import io.elftrace.app.core.db.RenameRecord
import io.elftrace.app.core.db.SessionRecord
import io.elftrace.app.core.db.WorkspaceStore
import io.elftrace.app.core.models.BuildDiffReport
import java.io.File
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** How sure a match between two builds is. */
enum class Confidence(val label: String) {
    /** Same symbol name, or the same bytes. */
    HIGH("Sure"),

    /** Very similar blocks, strings and calls. */
    MEDIUM("Likely"),

    /** Similar enough to pair, worth a look before it is applied. */
    LOW("Unsure")
}

/** One name or bookmark of the earlier build and where it goes in the open one. */
data class CarryMatch(
    val kind: Kind,
    val oldAddress: Long,
    val newAddress: Long,
    /** The user's name for the function, or the bookmark's name. */
    val name: String,
    val note: String = "",
    /** The function's own name in the open build, for the list. */
    val target: String,
    val confidence: Confidence,
    val similarity: Double,
    /** A bookmark inside a changed function goes to the function's start. */
    val movedToStart: Boolean = false
) {
    enum class Kind { NAME, BOOKMARK }
}

/** What comparing the two builds found. */
data class CarryPlan(
    val matches: List<CarryMatch>,
    /** Names and bookmarks whose function the open build has no partner for. */
    val unmatched: Int,
    /** Names already the same in the open build. */
    val already: Int,
    /** Patches of the earlier build, which do not carry over. */
    val patches: Int
)

/** Works out what carries over from one build to another. */
object CarryOverPlanner {
    fun plan(
        report: BuildDiffReport,
        renames: List<RenameRecord>,
        bookmarks: List<BookmarkRecord>,
        patches: Int,
        openRenames: List<RenameRecord>,
        openBookmarks: List<BookmarkRecord>
    ): CarryPlan {
        class Partner(val old: Long, val oldSize: Long, val new: Long, val name: String, val confidence: Confidence, val similarity: Double, val same: Boolean)
        val pairs = report.functions.mapNotNull { f ->
            val old = f.old ?: return@mapNotNull null
            val new = f.new ?: return@mapNotNull null
            val confidence = when {
                f.matchReason == "name" || f.matchReason == "body" || f.status == "unchanged" -> Confidence.HIGH
                f.similarity >= 0.85 -> Confidence.MEDIUM
                else -> Confidence.LOW
            }
            Partner(address(old.address), old.size, address(new.address), new.name, confidence, f.similarity, f.status == "unchanged")
        }
        val byStart = pairs.associateBy { it.old }
        fun containing(address: Long) = pairs.firstOrNull { address >= it.old && address < it.old + maxOf(it.oldSize, 1) }
        val openNames = openRenames.associate { it.address to it.name }
        val openMarks = openBookmarks.map { it.address }.toSet()
        val matches = mutableListOf<CarryMatch>()
        var unmatched = 0
        var already = 0
        for (r in renames) {
            val pair = byStart[r.address] ?: byStart[r.address and 1L.inv()]
            when {
                pair == null -> unmatched++
                openNames[pair.new] == r.name -> already++
                else -> matches += CarryMatch(
                    CarryMatch.Kind.NAME, r.address, pair.new, r.name, target = pair.name,
                    confidence = pair.confidence, similarity = pair.similarity
                )
            }
        }
        for (b in bookmarks) {
            val pair = containing(b.address)
            if (pair == null) {
                unmatched++
                continue
            }
            val offset = b.address - pair.old
            val keepOffset = offset == 0L || pair.same
            val target = if (keepOffset) pair.new + offset else pair.new
            if (target in openMarks) {
                already++
                continue
            }
            matches += CarryMatch(
                CarryMatch.Kind.BOOKMARK, b.address, target, b.name, b.note, pair.name,
                pair.confidence, pair.similarity, movedToStart = !keepOffset
            )
        }
        return CarryPlan(
            matches.sortedWith(compareBy({ it.confidence }, { it.kind }, { it.newAddress })),
            unmatched, already, patches
        )
    }

    private fun address(text: String): Long = text.removePrefix("0x").toLongOrNull(16) ?: -1
}

/** Where carrying work over stands, for its sheet. */
sealed interface CarryOverState {
    data object Hidden : CarryOverState

    /** The open build has no notes, and an earlier one of the same name has. */
    data class Offer(val from: SessionRecord) : CarryOverState
    data class Comparing(val from: SessionRecord) : CarryOverState
    data class Ready(val from: SessionRecord, val plan: CarryPlan, val chosen: Set<Int>) : CarryOverState
    data class Done(val message: String) : CarryOverState
    data class Failed(val message: String) : CarryOverState
}

/**
 * Carries names, bookmarks and their notes from an earlier build of a library
 * to the open one: the two are compared with `diff_builds`, the matches are
 * listed with how sure each is, and only the chosen ones are written.
 */
class CarryOver(
    private val scope: CoroutineScope,
    private val store: WorkspaceStore,
    private val native: CoroutineContext,
    /** Key of the open library, empty when none (or a bundle) is open. */
    private val openKey: () -> String,
    private val openName: () -> String,
    /** Compares the open library with the file at the path, old side first. */
    private val compare: (String) -> BuildDiffReport,
    private val locate: suspend (SessionRecord) -> File?,
    private val reopen: () -> Unit
) {
    private val _state = MutableStateFlow<CarryOverState>(CarryOverState.Hidden)
    val state: StateFlow<CarryOverState> = _state.asStateFlow()
    private var job: Job? = null
    private val offered = mutableSetOf<String>()

    /**
     * After a library opens: offers the newest other build of the same file
     * name that has names or bookmarks, once per pair, when the open one has none.
     */
    fun suggest() {
        val key = openKey().ifEmpty { return }
        val name = openName()
        scope.launch {
            val choice = withContext(native) {
                if (store.renames(key).isNotEmpty() || store.bookmarks(key).isNotEmpty()) return@withContext null
                store.files()
                    .filter { it.session.fileKey != key && it.session.displayName == name }
                    .filter { it.renames + it.bookmarks > 0 }
                    .map { it.session }
                    .firstOrNull { "$key>${it.fileKey}" !in offered }
            } ?: return@launch
            offered += "$key>${choice.fileKey}"
            if (_state.value == CarryOverState.Hidden) _state.value = CarryOverState.Offer(choice)
        }
    }

    /** Compares the open library with [from] and lists what would carry over. */
    fun start(from: SessionRecord) {
        job?.cancel()
        _state.value = CarryOverState.Comparing(from)
        job = scope.launch {
            _state.value = try {
                withContext(native) {
                    val key = openKey().ifEmpty { throw IllegalStateException("Open the new version of the library first") }
                    if (key == from.fileKey) throw IllegalStateException("That is the open file")
                    val copy = locate(from)
                        ?: throw IllegalStateException("${from.title} has no copy here. Open it once, then try again.")
                    val report = compare(copy.path)
                    report.error?.let { throw IllegalStateException(it) }
                    val plan = CarryOverPlanner.plan(
                        report,
                        store.renames(from.fileKey),
                        store.bookmarks(from.fileKey),
                        store.journal(from.fileKey).size,
                        store.renames(key),
                        store.bookmarks(key)
                    )
                    val chosen = plan.matches.indices.filter { plan.matches[it].confidence != Confidence.LOW }.toSet()
                    CarryOverState.Ready(from, plan, chosen)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                CarryOverState.Failed(e.message ?: "The builds could not be compared")
            }
        }
    }

    fun toggle(index: Int) {
        val ready = _state.value as? CarryOverState.Ready ?: return
        _state.value = ready.copy(chosen = if (index in ready.chosen) ready.chosen - index else ready.chosen + index)
    }

    fun chooseAll(all: Boolean) {
        val ready = _state.value as? CarryOverState.Ready ?: return
        _state.value = ready.copy(chosen = if (all) ready.plan.matches.indices.toSet() else emptySet())
    }

    /** Writes the chosen matches and opens the library again to show them. */
    fun apply() {
        val ready = _state.value as? CarryOverState.Ready ?: return
        job = scope.launch {
            _state.value = try {
                withContext(native) {
                    val key = openKey().ifEmpty { throw IllegalStateException("The library was closed") }
                    val chosen = ready.chosen.sorted().map { ready.plan.matches[it] }
                    val names = chosen.filter { it.kind == CarryMatch.Kind.NAME }
                    val marks = chosen.filter { it.kind == CarryMatch.Kind.BOOKMARK }
                    store.importNotes(
                        fileKey = key,
                        session = null,
                        renames = names.map { RenameRecord(key, it.newAddress, it.name) },
                        bookmarks = marks.map {
                            BookmarkRecord(fileKey = key, address = it.newAddress, name = it.name, note = it.note)
                        },
                        notes = emptyList(),
                        journal = emptyList()
                    )
                    reopen()
                    CarryOverState.Done(
                        "Carried over " + listOf(
                            names.size to "name",
                            marks.size to "bookmark"
                        ).filter { it.first > 0 }.joinToString(" and ") { (n, what) -> "$n $what" + if (n == 1) "" else "s" }
                            .ifEmpty { "nothing" } + " from ${ready.from.title}"
                    )
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                CarryOverState.Failed(e.message ?: "It did not work")
            }
        }
    }

    fun dismiss() {
        job?.cancel()
        job = null
        _state.value = CarryOverState.Hidden
    }
}
