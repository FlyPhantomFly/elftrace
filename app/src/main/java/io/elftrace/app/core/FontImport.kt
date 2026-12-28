package io.elftrace.app.core

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest

/** Keeps a private copy of a font the user picked, for the code panes. */
object FontImport {
    const val MAX_BYTES = 20L * 1024 * 1024
    private const val PREFIX = "code_font_"

    /**
     * Copies a TrueType or OpenType font into [dir]. The copy is named after its
     * bytes, so a changed font has a new path. Call [keepOnly] once Android has
     * accepted it.
     */
    fun copy(input: InputStream, dir: File, limit: Long = MAX_BYTES): File {
        val bytes = ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            if (bytes.size() + read > limit) throw IOException("The font is larger than ${limit shr 20} MB")
            bytes.write(buffer, 0, read)
        }
        val data = bytes.toByteArray()
        if (!isFont(data)) throw IOException("Not a TrueType or OpenType font")
        val hash = MessageDigest.getInstance("SHA-256").digest(data).take(8).joinToString("") { "%02x".format(it) }
        return File(dir, "$PREFIX$hash").also { it.writeBytes(data) }
    }

    /** Removes every imported font in [dir] but [font]; all of them if it is null. */
    fun keepOnly(dir: File, font: File?) {
        dir.listFiles { file -> file.name.startsWith(PREFIX) && file != font }?.forEach { it.delete() }
    }

    private fun isFont(data: ByteArray): Boolean {
        if (data.size < 12) return false
        val magic = String(data, 0, 4, Charsets.ISO_8859_1)
        return magic == "\u0000\u0001\u0000\u0000" || magic == "OTTO" || magic == "true" || magic == "ttcf"
    }
}
