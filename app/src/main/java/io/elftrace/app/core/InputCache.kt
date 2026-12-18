package io.elftrace.app.core

import android.content.Context
import io.elftrace.app.core.db.RECENT_LIMIT
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest

/**
 * The app-private copies of the files the picker hands over.
 *
 * Each open gets its own file, named by the SHA-256 of its bytes, so the RECENT
 * row can reopen any of the last few instead of only the one opened last. Older
 * copies are deleted on every new one, and the folder lives in the cache
 * directory, which Android may reclaim under storage pressure.
 */
object InputCache {
    /** How many opened files stay on disk; the RECENT row shows this many. */
    const val KEPT = RECENT_LIMIT

    private const val FOLDER = "inputs"
    private const val BUFFER = 64 * 1024

    /** Copies [input] into the cache and returns the file it landed in. */
    fun store(context: Context, input: InputStream, displayName: String): File {
        val dir = File(context.cacheDir, FOLDER).apply { mkdirs() }
        val part = File(dir, "${System.nanoTime()}.part")
        try {
            val digest = MessageDigest.getInstance("SHA-256")
            part.outputStream().use { out ->
                val buffer = ByteArray(BUFFER)
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    digest.update(buffer, 0, read)
                    out.write(buffer, 0, read)
                }
            }
            val key = digest.digest().joinToString("") { "%02x".format(it) }
            val target = File(dir, "$key.${extensionOf(displayName)}")
            // The same bytes opened twice is one copy: keep the one on disk.
            if (target.exists() && target.length() == part.length()) {
                part.delete()
            } else {
                target.delete()
                if (!part.renameTo(target)) throw IOException("cannot cache $displayName")
            }
            // Newest wins when pruning, so re-opening an old file keeps it.
            target.setLastModified(System.currentTimeMillis())
            prune(dir)
            return target
        } finally {
            part.delete()
        }
    }

    /** Deletes every copy except the [keep] most recently used. */
    fun prune(dir: File, keep: Int = KEPT) {
        val files = dir.listFiles()?.filter { it.isFile } ?: return
        files.filter { it.name.endsWith(".part") }.forEach { it.delete() }
        files.filterNot { it.name.endsWith(".part") }
            .sortedByDescending { it.lastModified() }
            .drop(keep)
            .forEach { it.delete() }
    }

    /** Keeps the extension the app was handed, so the copy still reads as a `.so`. */
    private fun extensionOf(displayName: String): String {
        val ext = displayName.substringAfterLast('.', "").lowercase()
        return if (ext.length in 1..8 && ext.all { it.isLetterOrDigit() }) ext else "bin"
    }
}
