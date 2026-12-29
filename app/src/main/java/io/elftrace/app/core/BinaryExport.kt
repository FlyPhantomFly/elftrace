package io.elftrace.app.core

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import androidx.annotation.RequiresApi
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream

/**
 * Writes a binary into the real public Download/ folder — no app-scoped copy
 * and no runtime permission. On API 29+ a MediaStore insert into the Downloads
 * collection needs zero permissions; on API < 29 (minSdk 24) the legacy public
 * directory plus WRITE_EXTERNAL_STORAGE is used.
 *
 * Used by the app's own patched-binary and Hermes-bundle exports. The MCP
 * server does not write here: it saves into its home folder.
 */
object BinaryExport {
    private val saved = java.util.concurrent.ConcurrentHashMap<String, SavedFile>()

    /** The file behind a path this class returned, or null when other apps cannot be handed it. */
    fun savedAt(path: String): SavedFile? = saved[path]

    /**
     * Returns the path shown to the user (`Download/<name>`). Throws when the
     * file could not be written.
     */
    fun toDownloads(context: Context, displayName: String, bytes: ByteArray): String =
        toDownloads(context, displayName) { it.write(bytes) }

    /** The same for a file, copied without loading it into memory. */
    fun toDownloads(context: Context, displayName: String, file: File): String =
        toDownloads(context, displayName) { out -> file.inputStream().use { it.copyTo(out) } }

    private fun toDownloads(context: Context, displayName: String, write: (OutputStream) -> Unit): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            return mediaStore(context, displayName, write)
        }
        val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        dir.mkdirs()
        val file = File(dir, displayName)
        FileOutputStream(file).use(write)
        return file.absolutePath
    }

    /**
     * Insert the bytes into the shared Download/ collection via MediaStore.
     * If a file with the same name already exists (owned by this app), it is
     * replaced so repeated exports don't accumulate duplicates.
     */
    @RequiresApi(Build.VERSION_CODES.Q)
    private fun mediaStore(context: Context, displayName: String, write: (OutputStream) -> Unit): String {
        val resolver = context.contentResolver
        val collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI

        // Remove only a previous export this app owns with the same display
        // name. The app holds all-files access for the MCP home folder, so a
        // delete filtered by name alone could remove another app's (or the
        // user's) file from Downloads.
        try {
            resolver.delete(
                collection,
                "${MediaStore.Downloads.DISPLAY_NAME} = ? AND " +
                    "${MediaStore.MediaColumns.OWNER_PACKAGE_NAME} = ?",
                arrayOf(displayName, context.packageName)
            )
        } catch (_: Exception) {
        }

        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, displayName)
            put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream")
            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val uri = resolver.insert(collection, values)
            ?: throw IllegalStateException("MediaStore refused $displayName")
        try {
            val stream = resolver.openOutputStream(uri)
                ?: throw IllegalStateException("MediaStore gave no stream for $displayName")
            stream.use(write)
        } catch (t: Throwable) {
            // A row left pending is invisible in every file manager, and only the
            // platform's own 7-day sweep would ever remove it.
            runCatching { resolver.delete(uri, null, null) }
            throw t
        }
        val clear = ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }
        resolver.update(uri, clear, null, null)
        // The store renames a name it already holds ("name (1).so"), so the
        // path the user is shown has to be the name the row actually got.
        val name = storedName(resolver, uri) ?: displayName
        return "Download/$name".also { saved[it] = SavedFile(uri, name) }
    }

    /** The display name the store gave [uri], or null when it cannot be read. */
    @RequiresApi(Build.VERSION_CODES.Q)
    private fun storedName(resolver: android.content.ContentResolver, uri: android.net.Uri): String? =
        runCatching {
            resolver.query(uri, arrayOf(MediaStore.Downloads.DISPLAY_NAME), null, null, null)
                ?.use { cursor -> if (cursor.moveToFirst()) cursor.getString(0) else null }
        }.getOrNull()
}
