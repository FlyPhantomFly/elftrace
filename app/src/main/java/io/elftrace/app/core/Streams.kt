package io.elftrace.app.core

import java.io.ByteArrayOutputStream
import java.io.InputStream

/** Up to [limit] bytes; `InputStream.readNBytes` needs Android 13. */
internal fun InputStream.readAtMost(limit: Int): ByteArray {
    val out = ByteArrayOutputStream()
    val buffer = ByteArray(64 * 1024)
    while (out.size() < limit) {
        val n = read(buffer, 0, minOf(buffer.size, limit - out.size()))
        if (n < 0) break
        out.write(buffer, 0, n)
    }
    return out.toByteArray()
}
