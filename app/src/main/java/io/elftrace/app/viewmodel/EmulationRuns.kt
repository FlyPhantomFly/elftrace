package io.elftrace.app.viewmodel

import com.google.gson.Gson
import io.elftrace.app.core.db.RunRecord
import io.elftrace.app.core.models.EmulationReport
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/** One kept emulator run of [function]: what went in and what came back. */
data class SavedRun(
    val id: Long,
    val function: Long,
    val form: EmulationForm,
    val withObject: Boolean,
    val report: EmulationReport,
    val created: Long
) {
    /** The inputs in a few words, for a list. */
    val inputs: String
        get() = listOfNotNull(
            form.args.trim().takeIf { it.isNotEmpty() }?.let { "($it)" },
            form.stackString.takeIf { it.isNotBlank() }?.let { "\"$it\"" },
            form.buffer.takeIf { it.isNotEmpty() }?.let { "buffer" },
            "with object".takeIf { withObject },
            "+${form.extras} more".takeIf { form.extras > (if (form.buffer.isNotEmpty()) 1 else 0) }
        ).joinToString(" ").ifEmpty { "no inputs" }

    /** The result in a few words, for a list. */
    val outcome: String
        get() = when {
            report.error != null -> "failed"
            report.fault != null -> "fault at 0x%X".format(report.fault.address)
            report.returned -> "returned 0x%X".format(report.return_value)
            else -> report.stop_reason.ifEmpty { "stopped" }
        }
}

/** What a run is stored as: the form and whether an object was built. */
private data class StoredInputs(val form: EmulationForm = EmulationForm(), val withObject: Boolean = false)

/** One line of a comparison: [left] is the older run. */
data class RunLine(val section: String, val label: String, val left: String, val right: String) {
    val same: Boolean get() = left == right
}

/** The lines of two runs that are set in either, inputs first; the older is [a]. */
fun compareRuns(a: SavedRun, b: SavedRun): List<RunLine> {
    fun inputs(run: SavedRun) = with(run.form) {
        listOf(
            "Arguments" to args.trim(),
            "Stack string" to stackString,
            "Stop at" to (stopAt?.let { "0x%X".format(it) } ?: ""),
            "Buffer" to buffer,
            "Java values" to java.filter { it != JavaArgument() }
                .joinToString(", ") { "${it.index}=${it.text}" },
            "First call" to setup.trim(),
            "App" to app.packageName,
            "Object" to (if (run.withObject) "built" else "")
        )
    }

    fun result(run: SavedRun) = with(run.report) {
        listOf(
            "Error" to (error ?: ""),
            "Stopped" to stop_reason,
            "Fault" to (fault?.let { "${it.access} 0x%X".format(it.address).trim() } ?: ""),
            "Return" to (if (error == null) "0x%X (%d)".format(return_value, return_value) else ""),
            "Return string" to (return_string ?: ""),
            "Buffer after" to (output ?: ""),
            "Imports" to imports_called.joinToString(", ") { "${it.name}×${it.calls}" },
            "Writes" to (if (writes.isEmpty()) "" else "${writes.size}, $write_bytes bytes"),
            "Memory changed" to (if (memory_changes.isEmpty()) "" else "${memory_changes.size} places"),
            "Strings" to strings.joinToString(", "),
            "Notes" to (if (warnings.isEmpty()) "" else "${warnings.size}")
        )
    }

    fun lines(section: String, left: List<Pair<String, String>>, right: List<Pair<String, String>>) =
        left.zip(right).mapNotNull { (l, r) ->
            RunLine(section, l.first, l.second, r.second).takeIf { l.second.isNotEmpty() || r.second.isNotEmpty() }
        }
    return lines("Inputs", inputs(a), inputs(b)) + lines("Result", result(a), result(b))
}

/**
 * The emulator runs kept for the open library, the newest first. A finished
 * run is kept with its function; the store holds the newest 10 of each.
 */
class EmulationRuns(private val store: RunStore) {
    interface RunStore {
        suspend fun save(function: Long, form: String, report: String): Long?
        suspend fun load(): List<RunRecord>
        suspend fun remove(id: Long)
    }

    private val gson = Gson()
    private val _runs = MutableStateFlow<List<SavedRun>>(emptyList())
    val runs: StateFlow<List<SavedRun>> = _runs.asStateFlow()

    /** The library changed: its runs, or none. */
    suspend fun reload() {
        _runs.value = store.load().mapNotNull(::decode)
    }

    fun clear() {
        _runs.value = emptyList()
    }

    /** Keeps a finished run. A cancelled one says nothing worth keeping. */
    suspend fun keep(function: Long, form: EmulationForm, withObject: Boolean, report: EmulationReport) {
        if (report.error?.contains("cancel", ignoreCase = true) == true) return
        val inputs = gson.toJson(StoredInputs(form, withObject))
        val json = gson.toJson(slim(report))
        val id = store.save(function, inputs, json) ?: return
        val run = SavedRun(id, function, form, withObject, report, System.currentTimeMillis())
        _runs.update { old ->
            val same = old.filter { it.function == function }
            val dropped = same.drop(RUNS_PER_FUNCTION - 1).map { it.id }.toSet()
            listOf(run) + old.filter { it.id !in dropped }
        }
    }

    suspend fun remove(run: SavedRun) {
        store.remove(run.id)
        _runs.update { old -> old.filter { it.id != run.id } }
    }

    private fun decode(record: RunRecord): SavedRun? = runCatching {
        val inputs = gson.fromJson(record.form, StoredInputs::class.java) ?: return null
        val report = gson.fromJson(record.report, EmulationReport::class.java) ?: return null
        SavedRun(record.id, record.function, inputs.form, inputs.withObject, report, record.created)
    }.getOrNull()

    /** A run with a long trace and many memory changes is cut to what a comparison shows. */
    private fun slim(report: EmulationReport): EmulationReport {
        if (gson.toJson(report).length <= MAX_REPORT) return report
        return report.copy(trace = report.trace.take(20), memory_changes = report.memory_changes.take(20))
    }

    companion object {
        const val RUNS_PER_FUNCTION = 10

        /** Characters of JSON one stored report should stay under. */
        private const val MAX_REPORT = 128 * 1024
    }
}
