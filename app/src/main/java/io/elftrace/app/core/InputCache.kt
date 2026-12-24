package io.elftrace.app.core

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import io.elftrace.app.core.db.RECENT_LIMIT
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest

/**
 * The app-private copies of the files handed over by the picker or another app.
 *
 * Each open gets its own file, named by the SHA-256 of its bytes, so the RECENT
 * row can reopen any of the last few instead of only the one opened last. Older
 * copies are deleted on every new one, and the folder lives in the cache
 * directory, which Android may reclaim under storage pressure. [InputShelf]
 * holds the copies of pinned files, which stay.
 */
object InputCache {
    /** How many opened files stay on disk; the RECENT row shows this many. */
    const val KEPT = RECENT_LIMIT

    internal const val FOLDER = "inputs"

    /** For a script on its way to [InputShelf]: among the [KEPT] it would push out a library. */
    internal const val SCRIPT_FOLDER = "scripts"
    private const val BUFFER = 64 * 1024

    /** The Hermes bytecode header magic (`0x1f1903c103bc1fc6`, little endian). */
    private val HERMES_MAGIC = byteArrayOf(
        0xC6.toByte(), 0x1F, 0xBC.toByte(), 0x03,
        0xC1.toByte(), 0x03, 0x19, 0x1F
    )

    /** How an opened file should be routed by the app. */
    enum class Kind { HERMES, ELF, ZIP, OTHER }

    /** A file another app asked ELFTrace to open. */
    data class Incoming(val uri: Uri, val fallbackName: String)

    /**
     * The (uri, fallback name) carried by an `ACTION_VIEW` or `ACTION_SEND`
     * intent from another app, if any. `EXTRA_STREAM` is the documented share
     * slot; [ClipData] covers senders that only attach the stream there.
     *
     * Only `content://` is taken. The sender picks the URI but this app reads
     * it, so a `file://` one could name a file in this app's own private folder.
     */
    fun incomingFromIntent(intent: Intent?): Incoming? {
        if (intent == null) return null
        val uri = when (intent.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> streamOf(intent)
                ?: intent.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.uri
            else -> null
        }?.takeIf { it.scheme.equals("content", ignoreCase = true) } ?: return null
        val fallback = when (intent.type?.lowercase()) {
            "application/vnd.android.package-archive" -> "target.apk"
            "application/x-sharedlib" -> "target.so"
            else -> "target.bin"
        }
        return Incoming(uri, fallback)
    }

    private fun streamOf(intent: Intent): Uri? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(Intent.EXTRA_STREAM) as? Uri
        }

    /**
     * The kind of bytes in [header] under [displayName]. Hermes bundles are
     * routed by a bundle filename or their header magic, ELF and ZIP by magic;
     * everything else still goes through the ELF loader so it gets the usual
     * "unsupported format" error rather than a misleading message.
     */
    fun classify(displayName: String, header: ByteArray): Kind {
        if (isHermesName(displayName)) return Kind.HERMES
        if (header.size >= 4 &&
            header[0] == 0x7F.toByte() &&
            header[1] == 'E'.code.toByte() &&
            header[2] == 'L'.code.toByte() &&
            header[3] == 'F'.code.toByte()
        ) {
            return Kind.ELF
        }
        if (header.size >= 2 && header[0] == 0x50.toByte() && header[1] == 0x4B.toByte()) {
            return Kind.ZIP
        }
        if (header.size >= HERMES_MAGIC.size &&
            HERMES_MAGIC.indices.all { header[it] == HERMES_MAGIC[it] }
        ) {
            return Kind.HERMES
        }
        return Kind.OTHER
    }

    private fun isHermesName(displayName: String): Boolean =
        displayName.endsWith(".hbc", ignoreCase = true) ||
            displayName.endsWith(".bundle", ignoreCase = true) ||
            displayName.equals("index.android.bundle", ignoreCase = true)

    /** The first [size] bytes of [uri], or fewer when it cannot be read. */
    fun peek(context: Context, uri: Uri, size: Int = HERMES_MAGIC.size): ByteArray {
        val buffer = ByteArray(size)
        try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                var total = 0
                while (total < size) {
                    val read = input.read(buffer, total, size - total)
                    if (read <= 0) break
                    total += read
                }
                return buffer.copyOf(total)
            }
        } catch (_: Exception) {
        }
        return ByteArray(0)
    }

    /**
     * `openInputStream` returns null when the URI is gone or the provider
     * refuses it. Callers must not silently skip the copy and open a stale file.
     */
    fun openStream(context: Context, uri: Uri): InputStream =
        context.contentResolver.openInputStream(uri)
            ?: throw IOException("Cannot read the selected file")

    /** The provider's display name safe to use as a file name under cacheDir. */
    fun displayName(context: Context, uri: Uri, fallback: String = "target.so"): String {
        var name: String? = null
        try {
            context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (nameIndex != -1 && cursor.moveToFirst()) {
                    name = cursor.getString(nameIndex)
                }
            }
        } catch (_: Exception) {
        }
        val fromProvider = sanitizeDisplayName(name)
        if (fromProvider != null) return fromProvider
        // A provider that does not answer DISPLAY_NAME can still expose the
        // file name in the URI path (file://, or document/primary:Download/…).
        val last = sanitizeDisplayName(uri.lastPathSegment)
        if (last != null && (uri.scheme == "file" || last.contains('.'))) return last
        return fallback
    }

    /**
     * DISPLAY_NAME is provider-supplied: a hostile or sloppy provider can send
     * "../databases/x" or an absolute path, and this name is used as a file name
     * under cacheDir. Keep only the last path component.
     */
    fun sanitizeDisplayName(raw: String?): String? {
        val base = raw?.substringAfterLast('/')?.substringAfterLast('\\')?.trim() ?: return null
        return base.ifEmpty { null }
    }

    /** Copies [input] into the cache and returns the file it landed in. */
    fun store(context: Context, input: InputStream, displayName: String, folder: String = FOLDER): File {
        val dir = File(context.cacheDir, folder).apply { mkdirs() }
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

    /** Copies [uri] into the cache under its provider display name. */
    fun storeUri(context: Context, uri: Uri, displayName: String, folder: String = FOLDER): File =
        openStream(context, uri).use { input -> store(context, input, displayName, folder) }

    /** Deletes every copy except the [keep] most recently used. */
    fun prune(dir: File, keep: Int = KEPT) {
        val files = dir.listFiles()?.filter { it.isFile } ?: return
        // A fresh one may belong to a copy that is still running.
        val abandoned = System.currentTimeMillis() - 60 * 60 * 1000
        files.filter { it.name.endsWith(".part") && it.lastModified() < abandoned }
            .forEach { it.delete() }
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
