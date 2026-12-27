package io.elftrace.app.viewmodel

import com.google.gson.JsonArray
import com.google.gson.JsonObject

/** A Java value for one parameter; [index] counts the way the arguments do, from 0. */
data class JavaArgument(val index: String = "", val text: String = "", val isObject: Boolean = false)

/** The app a native method asks about through its `Context`. */
data class JavaApp(val packageName: String = "", val codePath: String = "")

/** What the emulation form holds, as typed. The engine checks the values; it knows them better. */
data class EmulationForm(
    val args: String = "",
    val stackString: String = "",
    val stopAt: Long? = null,
    /** A buffer passed as the first argument: hex, or text when [bufferIsText]. */
    val buffer: String = "",
    val bufferIsText: Boolean = false,
    val java: List<JavaArgument> = emptyList(),
    /** An address and its arguments, called first in the same memory. */
    val setup: String = "",
    val app: JavaApp = JavaApp(),
    /** Import stub overrides as `name=value` pairs: number or C string. */
    val stubReturns: String = "",
    /** Record every import call with arguments and return value. */
    val stubLog: Boolean = false
) {
    /** How many of the less common inputs are filled in. */
    val extras: Int
        get() = listOf(buffer.isNotEmpty(), setup.isNotBlank(), app != JavaApp(), stubReturns.isNotBlank(), stubLog).count { it } +
            java.count { it != JavaArgument() }

    /** What is missing for a run, or null. */
    fun problem(): String? = when {
        java.any { it != JavaArgument() && it.index.trim().toIntOrNull() == null } ->
            "Give each Java value the number of its parameter, from 0"
        java.any { it.isObject && it.index.isNotBlank() && it.text.isBlank() } ->
            "Give each Java object a class, like android/content/Context"
        app.packageName.isBlank() != app.codePath.isBlank() ->
            "The app needs both its package name and its path"
        stubReturns.isNotBlank() && stubReturnsJson(stubReturns) == null ->
            "Stub returns: use name=value pairs like fgets=0, getenv=hello"
        else -> null
    }

    /** The arguments of the engine's `emulate_function`. */
    fun toJson(withObject: Boolean): String = JsonObject().apply {
        values(args).takeIf { it.size() > 0 }?.let { add("args", it) }
        if (stackString.isNotBlank()) addProperty("stack_string", stackString)
        stopAt?.let { addProperty("stop_at", it) }
        if (withObject) addProperty("construct_this", true)
        if (buffer.isNotEmpty()) {
            addProperty(if (bufferIsText) "input_bytes_text" else "input_bytes", buffer)
            // What the run left in the buffer is usually the reason to give one.
            addProperty("output_len", bufferSize().coerceIn(1, MAX_OUTPUT))
        }
        val filled = java.filter { it != JavaArgument() }
        filled.filter { !it.isObject }.takeIf { it.isNotEmpty() }?.let { add("string_args", slots(it, "value")) }
        filled.filter { it.isObject }.takeIf { it.isNotEmpty() }?.let { add("object_args", slots(it, "class")) }
        val call = values(setup)
        if (call.size() > 0) {
            add(
                "setup",
                JsonObject().apply {
                    add("address", call.remove(0))
                    add("args", call)
                }
            )
        }
        if (app.packageName.isNotBlank() && app.codePath.isNotBlank()) {
            add(
                "java_env",
                JsonObject().apply {
                    addProperty("package_name", app.packageName.trim())
                    addProperty("code_path", app.codePath.trim())
                }
            )
        }
        stubReturnsJson(stubReturns)?.let { if (it.size() > 0) add("stub_returns", it) }
        if (stubLog) addProperty("stub_log", true)
    }.toString()

    private fun bufferSize(): Int =
        if (bufferIsText) buffer.toByteArray().size else buffer.count { it.isLetterOrDigit() } / 2

    private fun values(text: String) = JsonArray().apply {
        text.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach(::add)
    }

    private fun slots(rows: List<JavaArgument>, key: String) = JsonArray().apply {
        rows.forEach { row ->
            add(
                JsonObject().apply {
                    addProperty("index", row.index.trim())
                    addProperty(key, if (row.isObject) row.text.trim() else row.text)
                }
            )
        }
    }

    private companion object {
        /** A result card shows bytes; it is not a hex editor. */
        const val MAX_OUTPUT = 4096
    }
}

/**
 * `fgets=0, getenv=hello, *printf=1` → {"fgets": 0, "getenv": "hello", "*printf": 1}.
 * A value that parses as a decimal or 0x integer becomes a number (the return
 * register); anything else is a string the emulator places on its heap and
 * returns a pointer to. Null when an entry is not `name=value`.
 */
internal fun stubReturnsJson(text: String): JsonObject? {
    val out = JsonObject()
    for (raw in text.split(',', '\n')) {
        val entry = raw.trim()
        if (entry.isEmpty()) continue
        val sep = entry.indexOf('=')
        if (sep <= 0) return null
        val name = entry.substring(0, sep).trim()
        val value = entry.substring(sep + 1).trim()
        if (name.isEmpty() || value.isEmpty()) return null
        val number = when {
            // A register value: 0xFFFFFFFFFFFFFFFF is -1.
            value.startsWith("0x", ignoreCase = true) ->
                runCatching { java.lang.Long.parseUnsignedLong(value.substring(2), 16) }
                    .getOrNull() ?: return null
            else -> value.toLongOrNull()
        }
        if (number != null) out.addProperty(name, number) else out.addProperty(name, value)
    }
    return out
}
