package io.elftrace.app.viewmodel

import io.elftrace.app.core.readAtMost
import java.io.IOException
import java.io.InputStream
import java.util.zip.GZIPInputStream

/** Largest signature file taken from the file picker, unpacked. */
private const val SIGNATURE_LIMIT = 32 * 1024 * 1024

/** A picked `.sig.json` or `.sigz` file, as the engine takes it. */
internal fun readSignatures(fileName: String, input: InputStream, limit: Int = SIGNATURE_LIMIT): PickedSignatures {
    val buffered = input.buffered()
    buffered.mark(2)
    val packed = buffered.read() == 0x1f && buffered.read() == 0x8b
    buffered.reset()
    val bytes = (if (packed) GZIPInputStream(buffered) else buffered).readAtMost(limit + 1)
    if (bytes.size > limit) throw IOException("The signature file is over ${limit / (1024 * 1024)} MB")
    val name = fileName.removeSuffix(".sigz").removeSuffix(".json").removeSuffix(".sig")
    return PickedSignatures(name.ifEmpty { fileName }, bytes.toString(Charsets.UTF_8))
}
