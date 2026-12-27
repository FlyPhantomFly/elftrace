package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.DeobfCandidate

/** Output of one direct decryptor run from the deobfuscation toolkit's lab. */
data class DecryptorRun(
    val candidate: DeobfCandidate,
    val input: String,
    /** `buffer` (in-place buffer, args [len]) or `stack` (C string at x0). */
    val mode: String,
    val hexInput: Boolean,
    val outputText: String? = null,
    val outputHex: String? = null,
    val note: String = "",
    val imports: List<String> = emptyList(),
    val failed: Boolean = false
)

/** The bytes of [text], pairs of hex digits with optional `0x` and separators; null otherwise. */
internal fun parseHexBytes(text: String): ByteArray? {
    val clean = text.trim()
        .replace("0x", "", ignoreCase = true)
        .replace(Regex("[\\s,:\\-]"), "")
    if (clean.isEmpty() || clean.length % 2 != 0 || !clean.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
        return null
    }
    return ByteArray(clean.length / 2) { clean.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}

/** Emulator output as text, or null when it is mostly binary. */
internal fun decodedBytesPreview(bytes: ByteArray): String? {
    val text = String(bytes, Charsets.UTF_8).trimEnd('\u0000')
    if (text.isEmpty()) return null
    val printable = text.count { it.code in 0x20..0x7E || it == '\n' || it == '\r' || it == '\t' }
    return text.takeIf { printable * 10 >= text.length * 9 }
}
