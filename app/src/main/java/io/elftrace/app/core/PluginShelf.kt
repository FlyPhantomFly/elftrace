package io.elftrace.app.core

import java.io.File
import java.security.MessageDigest

/**
 * The rules and scripts written in the app, one manifest per file, kept between
 * starts. [folder] also has the built-in plugins, which [NativeBackend] unpacks
 * there for the engine; [owns] tells the two apart.
 */
class PluginShelf(private val folder: File) {
    fun all(): List<String> = folder.listFiles { file -> owns(file.name) }.orEmpty()
        .sortedBy { it.lastModified() }
        .mapNotNull { runCatching { it.readText() }.getOrNull() }

    /** Replaces the manifest with this [id]. Throws when it cannot be written. */
    fun save(id: String, json: String) {
        folder.mkdirs()
        val file = file(id)
        val part = File(folder, file.name + ".part")
        try {
            part.writeText(json)
            if (!part.renameTo(file)) throw java.io.IOException("cannot write the plugin")
        } finally {
            part.delete()
        }
    }

    fun remove(id: String) {
        file(id).delete()
    }

    /** An id is whatever the author typed, so the file is named by its hash. */
    private fun file(id: String): File {
        val hash = MessageDigest.getInstance("SHA-256").digest(id.toByteArray()).take(12)
        return File(folder, hash.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') } + ".json")
    }

    companion object {
        private val OWN_NAME = Regex("[0-9a-f]{24}\\.json")

        /** Whether a file of this name was written here, and is not a built-in plugin. */
        fun owns(name: String): Boolean = OWN_NAME.matches(name)
    }
}
