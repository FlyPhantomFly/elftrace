package io.elftrace.app.core

import java.io.File
import java.io.IOException
import java.util.zip.Deflater
import java.util.zip.GZIPOutputStream

/**
 * Where the copies of opened files are: [inputs], the cache of the last few
 * ([InputCache]), and [pinned], for files the user wants to keep. Android may
 * empty the first, never the second. Files are named by the SHA-256 of their
 * content, which is also their key in the workspace.
 *
 * [scripts] has the `script.json` the user loaded for a Unity library, gzipped
 * and named by the library's key. It stays like a pinned file.
 */
class InputShelf(private val inputs: File, private val pinned: File, private val scripts: File) {

    /** Bytes that all copies take, and those that [free] would give back. */
    data class Usage(val total: Long, val freeable: Long)

    /** Where the file may be, best first. The caller checks the content. */
    fun candidates(key: String, path: String): List<File> =
        (named(pinned, key) + File(path) + named(inputs, key)).filter { it.isFile }.distinct()

    /** Copies [source] to the folder that stays, unless it is there. */
    fun pin(key: String, source: File): File {
        named(pinned, key).firstOrNull()?.let { return it }
        pinned.mkdirs()
        val part = File(pinned, "$key.part")
        try {
            source.copyTo(part, overwrite = true)
            val target = File(pinned, "$key.${source.extension.ifEmpty { "bin" }}")
            if (!part.renameTo(target)) throw IOException("cannot keep ${source.name}")
            return target
        } finally {
            part.delete()
        }
    }

    /**
     * Moves what is no longer pinned back to the cache. A file [inUse] keeps
     * its path; the next call moves it.
     */
    fun tidy(pinnedKeys: Set<String>, inUse: Set<String>) {
        for (file in pinned.listFiles().orEmpty()) {
            if (file.nameWithoutExtension in pinnedKeys || file.path in inUse) continue
            if (file.extension == "part" || named(inputs, file.nameWithoutExtension).isNotEmpty()) {
                file.delete()
                continue
            }
            inputs.mkdirs()
            if (!file.renameTo(File(inputs, file.name))) file.delete()
        }
    }

    /** Keeps [source] as the script of the library [key], in place of an earlier one. */
    fun keepScript(key: String, source: File) {
        scripts.mkdirs()
        val part = File(scripts, "$key.part")
        try {
            FastGzip(part).use { out -> source.inputStream().use { it.copyTo(out, 64 * 1024) } }
            if (!part.renameTo(scriptFile(key))) throw IOException("cannot keep ${source.name}")
        } finally {
            part.delete()
        }
    }

    fun script(key: String): File? = scriptFile(key).takeIf { key.isNotEmpty() && it.isFile }

    fun removeScript(key: String) {
        scriptFile(key).delete()
    }

    /** The libraries that have a script. */
    fun scriptKeys(): Set<String> = scripts.list().orEmpty()
        .filter { it.endsWith(SCRIPT_SUFFIX) }
        .map { it.removeSuffix(SCRIPT_SUFFIX) }
        .toSet()

    private fun scriptFile(key: String) = File(scripts, key + SCRIPT_SUFFIX)

    /** The user waits for it, and the names repeat so much that the fastest level does well. */
    private class FastGzip(file: File) : GZIPOutputStream(file.outputStream(), 64 * 1024) {
        init {
            def.setLevel(Deflater.BEST_SPEED)
        }
    }

    /** Deletes every copy of one file, and its script. */
    fun remove(key: String) {
        removeScript(key)
        (named(pinned, key) + named(inputs, key)).forEach { it.delete() }
    }

    fun usage(inUse: Set<String>): Usage {
        val cached = inputs.listFiles().orEmpty().filter { it.isFile }
        val kept = pinned.listFiles().orEmpty().filter { it.isFile }
        val named = scripts.listFiles().orEmpty().filter { it.isFile }
        return Usage(
            total = (cached + kept + named).sumOf { it.length() },
            freeable = cached.filter { removable(it, inUse) }.sumOf { it.length() }
        )
    }

    /** Deletes the cached copies, not the pinned ones and none [inUse]. */
    fun free(inUse: Set<String>) {
        inputs.listFiles().orEmpty().filter { removable(it, inUse) }.forEach { it.delete() }
    }

    private fun removable(file: File, inUse: Set<String>) =
        file.isFile && file.extension != "part" && file.path !in inUse

    private fun named(dir: File, key: String): List<File> =
        if (key.isEmpty()) {
            emptyList()
        } else {
            dir.listFiles { file -> file.nameWithoutExtension == key && file.extension != "part" }.orEmpty().toList()
        }

    private companion object {
        const val SCRIPT_SUFFIX = ".json.gz"
    }
}
