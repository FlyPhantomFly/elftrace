package io.elftrace.app.viewmodel

import io.elftrace.app.core.PackageInstall.Existing
import io.elftrace.app.core.RebuiltPackage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The package an open library or bundle was taken from. */
data class PackageOrigin(
    val source: ApkSource,
    /** The APK file, when the package is made of several. */
    val apk: String?,
    /** The member's full name, `split.apk!/lib/…` in a split bundle; empty when no open file goes back. */
    val member: String,
    /** Changes to the app's bytecode that go in too. */
    val dexEdits: List<io.elftrace.app.core.models.DexEdit> = emptyList()
) {
    /** What goes into the copy, in a line. */
    val changes: String
        get() = listOfNotNull(
            member.takeIf { it.isNotEmpty() },
            dexEdits.size.takeIf { it > 0 }?.let { if (it == 1) "1 change to the code" else "$it changes to the code" }
        ).joinToString(" and ")

    /** The app, for what an emulated function asks its Context. */
    val app: JavaApp?
        get() = source.packageName?.let { JavaApp(it, source.paths.firstOrNull().orEmpty()) }
}

/** What rebuilding needs from Android, so its state can be tested on the JVM. */
interface RebuildEngine {
    suspend fun build(origin: PackageOrigin, progress: (String) -> Unit, check: () -> Unit): RebuiltPackage
    fun existing(rebuilt: RebuiltPackage): Existing
    fun save(rebuilt: RebuiltPackage, label: String): String
    suspend fun install(rebuilt: RebuiltPackage): String?
    fun askToUninstall(packageName: String)
    fun discard()
}

data class RebuildState(
    val origin: PackageOrigin,
    /** What is being done, or null. */
    val working: String? = null,
    val built: RebuiltPackage? = null,
    val existing: Existing = Existing.None,
    val installed: Boolean = false,
    val savedTo: String? = null,
    val error: String? = null
)

/** State of the sheet that puts a changed file back into its app; null while closed. */
class ApkRebuilder(
    private val scope: CoroutineScope,
    private val engine: RebuildEngine,
    private val io: CoroutineDispatcher
) {
    private val _state = MutableStateFlow<RebuildState?>(null)
    val state: StateFlow<RebuildState?> = _state.asStateFlow()
    private var job: Job? = null

    fun show(origin: PackageOrigin) {
        close()
        _state.value = RebuildState(origin)
    }

    fun close() {
        val busy = job
        job = null
        busy?.cancel()
        if (_state.value == null) return
        _state.value = null
        // After the work has stopped writing to the files it leaves behind.
        scope.launch {
            busy?.join()
            if (_state.value == null) withContext(io) { engine.discard() }
        }
    }

    fun build() = work("Reading the package") { origin ->
        val built = withContext(io) {
            engine.build(origin, { step -> change { copy(working = step) } }, { ensureActive() })
        }
        val existing = withContext(io) { engine.existing(built) }
        change { copy(built = built, existing = existing) }
    }

    fun save() = withBuilt("Saving") { origin, built ->
        val path = withContext(io) { engine.save(built, origin.source.label) }
        change { copy(savedTo = path) }
    }

    fun install() = withBuilt("Installing") { _, built ->
        val failure = withContext(io) { engine.install(built) }
        val existing = withContext(io) { engine.existing(built) }
        change { copy(installed = failure == null, error = failure, existing = existing) }
    }

    /**
     * The original may be the only copy of the app on this device, and the
     * rebuilt one goes when the sheet closes: so that is saved first.
     */
    fun uninstall() = withBuilt("Saving a copy") { origin, built ->
        if (_state.value?.savedTo == null) {
            val path = withContext(io) { engine.save(built, origin.source.label) }
            change { copy(savedTo = path) }
        }
        engine.askToUninstall(built.packageName)
    }

    /** The user is back from another screen, where the old app may have been removed. */
    fun lookAgain() {
        val built = _state.value?.built ?: return
        if (job?.isActive == true) return
        scope.launch {
            val existing = withContext(io) { engine.existing(built) }
            change { if (this.built == built) copy(existing = existing) else this }
        }
    }

    private fun withBuilt(step: String, block: suspend (PackageOrigin, RebuiltPackage) -> Unit) {
        val built = _state.value?.built ?: return
        work(step) { block(it, built) }
    }

    private fun work(step: String, block: suspend CoroutineScope.(PackageOrigin) -> Unit) {
        val origin = _state.value?.origin ?: return
        if (job?.isActive == true) return
        change { copy(working = step, error = null) }
        job = scope.launch {
            try {
                block(origin)
                change { copy(working = null) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                change { copy(working = null, error = e.message ?: "It did not work") }
            }
        }
    }

    private fun change(edit: RebuildState.() -> RebuildState) = _state.update { it?.edit() }
}
