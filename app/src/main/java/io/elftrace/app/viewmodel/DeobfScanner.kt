package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.FullListing
import io.elftrace.app.core.models.Instruction
import io.elftrace.app.ui.screens.ObfFinding
import io.elftrace.app.ui.screens.StackString
import io.elftrace.app.ui.screens.decodeBase64
import io.elftrace.app.ui.screens.looksBase64
import io.elftrace.app.ui.screens.parseHexBytes
import io.elftrace.app.ui.screens.printableScore
import io.elftrace.app.ui.screens.renderText
import io.elftrace.app.ui.screens.scanObfuscation
import io.elftrace.app.ui.screens.scanStackStrings
import io.elftrace.app.ui.screens.xorRepeating

/** One automatically decoded string candidate. */
data class DeobfDecoded(
    val address: Long,
    val original: String,
    val text: String,
    val label: String,
    /** "strings" for static candidates, "emulation" for emulated decryptors. */
    val source: String = "strings"
)

/** Result of one automatic deobfuscation pass over the open binary. */
data class DeobfReport(
    val decoded: List<DeobfDecoded> = emptyList(),
    val emulated: List<DeobfDecoded> = emptyList(),
    val stackStrings: List<StackString> = emptyList(),
    val patterns: List<ObfFinding> = emptyList(),
    /** Functions that look like string decryptors, for the one-tap lab. */
    val decryptors: List<EmuCandidate> = emptyList(),
    /** Suspicious ciphertext-looking strings offered as lab inputs. */
    val decryptorInputs: List<String> = emptyList(),
    val scannedAt: Long = 0L
) {
    val total: Int get() = decoded.size + emulated.size + stackStrings.size + patterns.size
}

/** A function that looks like it decrypts a buffer in place. */
data class EmuCandidate(val address: Long, val name: String)

/** Output of one direct decryptor run from the Deobfuscation toolkit's lab. */
data class DecryptorRun(
    val candidate: EmuCandidate,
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

private fun vowelRatio(s: String): Float {
    val letters = s.count { it.isLetter() }
    if (letters == 0) return 0f
    val vowels = s.count { it.lowercaseChar() in "aeiou" }
    return vowels.toFloat() / letters
}

private fun printableRatio(bytes: ByteArray): Float {
    if (bytes.isEmpty()) return 0f
    var ok = 0
    for (b in bytes) {
        val v = b.toInt() and 0xFF
        if (v in 0x20..0x7E || v == '\n'.code || v == '\t'.code) ok++
    }
    return ok.toFloat() / bytes.size
}

private fun looksHex(text: String): Boolean {
    val t = text.trim()
    return t.length >= 8 && t.length % 2 == 0 && t.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }
}

private fun looksSuspicious(text: String): Boolean {
    val t = text.trim()
    if (t.length < 5) return false
    if (looksBase64(t) || looksHex(t)) return true
    val letters = t.count { it.isLetter() }
    if (letters >= 4 && vowelRatio(t) < 0.12f) return true
    // Mostly punctuation/digits with letters mixed in: typical XOR output.
    val weird = t.count { !it.isLetterOrDigit() && it != ' ' && it != '_' && it != '-' && it != '.' && it != '/' && it != ':' && it != '%' }
    return t.length >= 8 && weird * 4 >= t.length
}

private fun decentText(bytes: ByteArray, minLetters: Int = 2): Boolean {
    if (bytes.size < 4) return false
    if (printableRatio(bytes) < 0.9f) return false
    val s = String(bytes, Charsets.UTF_8)
    return s.count { it.isLetter() } >= minLetters
}

private data class XorHit(val key: Int, val score: Float, val bytes: ByteArray)

private fun bestSingleXor(bytes: ByteArray): XorHit? {
    var bestKey = -1
    var bestScore = -100f
    var bestOut: ByteArray? = null
    val limit = minOf(bytes.size, 256)
    for (key in 1..255) {
        var score = 0f
        for (i in 0 until limit) {
            val v = (bytes[i].toInt() xor key) and 0xFF
            score += when {
                v in 0x61..0x7A -> 2.2f
                v in 0x41..0x5A -> 1.9f
                v == ' '.code -> 2.0f
                v in 0x30..0x39 -> 1.4f
                v in 0x20..0x7E -> 1.0f
                else -> -4.0f
            }
        }
        score /= limit
        if (score > bestScore) {
            bestScore = score
            bestKey = key
        }
    }
    if (bestKey < 0) return null
    bestOut = ByteArray(bytes.size) { i -> (bytes[i].toInt() xor bestKey).toByte() }
    return XorHit(bestKey, bestScore, bestOut!!)
}

/** Immediate XOR keys found in code, e.g. `eor w8, w8, #0x5a` or `xor al, 0x5a`. */
private fun extractXorKeys(insns: List<Instruction>): List<Int> {
    val keys = LinkedHashSet<Int>()
    for (ins in insns) {
        val m = ins.mnemonic.lowercase()
        if (keys.size >= 32) break
        if (m == "eor" || m == "eors" || m == "xor" || m == "xorb" || m == "xorps") {
            val op = ins.op_str.lowercase()
            val hash = op.lastIndexOf('#')
            val immText = when {
                hash >= 0 -> op.substring(hash + 1).trim()
                m.startsWith("xor") && op.contains(",") -> op.substringAfterLast(",").trim()
                else -> null
            } ?: continue
            val value = immText.removePrefix("0x").toLongOrNull(if (immText.startsWith("0x")) 16 else 10) ?: continue
            val byte = (value and 0xFF).toInt()
            if (byte != 0) keys.add(byte)
        }
    }
    return keys.toList()
}

/**
 * Auto-detect and decode suspicious strings in the whole-image listing:
 * base64/hex payloads, single-byte XOR brute force and XOR keys found in code.
 */
fun scanDecodedStrings(full: FullListing): List<DeobfDecoded> {
    if (full.strings.isEmpty()) return emptyList()
    val out = ArrayList<DeobfDecoded>()
    val seen = HashSet<String>()
    val codeKeys = extractXorKeys(full.instructions)
    var examined = 0
    for (item in full.strings) {
        if (out.size >= 150) break
        val original = item.string
        if (original.length < 5 || original.length > 200) continue
        if (examined >= 6000) break
        examined++
        val bytes = original.toByteArray(Charsets.UTF_8)
        val origScore = printableScore(bytes)
        val suspicious = looksSuspicious(original)

        // Base64 payload
        if (looksBase64(original.trim())) {
            val decoded = decodeBase64(original.trim())
            if (decoded != null && decentText(decoded)) {
                val text = renderText(decoded)
                if (text != original && seen.add("${item.vaddr}:$text")) {
                    out.add(DeobfDecoded(item.vaddr, original, text, "Base64", "strings"))
                }
            }
        }

        // Hex payload
        if (looksHex(original.trim())) {
            val decoded = parseHexBytes(original.trim())
            if (decoded != null && decentText(decoded)) {
                val text = renderText(decoded)
                if (text != original && seen.add("${item.vaddr}:$text")) {
                    out.add(DeobfDecoded(item.vaddr, original, text, "Hex", "strings"))
                }
            }
        }

        if (!suspicious && original.length > 120) continue

        // XOR with keys seen in code
        for (key in codeKeys) {
            val decoded = ByteArray(bytes.size) { i -> (bytes[i].toInt() xor key).toByte() }
            if (decoded.contentEquals(bytes) || !decentText(decoded)) continue
            val score = printableScore(decoded)
            if (score >= 1.55f && score >= origScore + 0.6f) {
                val text = renderText(decoded)
                if (seen.add("${item.vaddr}:$text")) {
                    out.add(DeobfDecoded(item.vaddr, original, text, "XOR code key 0x%02x".format(key), "strings"))
                    break
                }
            }
        }

        // Single-byte XOR brute force on suspicious strings (or strings with no spaces)
        val noSpaces = original.length <= 40 && !original.contains(' ')
        if (suspicious || noSpaces) {
            val hit = bestSingleXor(bytes)
            if (hit != null && hit.score >= 1.55f && hit.score >= origScore + 0.7f && decentText(hit.bytes)) {
                val text = renderText(hit.bytes)
                if (text != original && seen.add("${item.vaddr}:$text")) {
                    val keyLabel = if (hit.key in 0x20..0x7E) {
                        "XOR 0x%02x '%c'".format(hit.key, hit.key)
                    } else {
                        "XOR 0x%02x".format(hit.key)
                    }
                    out.add(DeobfDecoded(item.vaddr, original, text, keyLabel, "strings"))
                }
            }
        }
    }
    return out.sortedBy { it.address }
}

/** Functions with an XOR instruction and a loop, or a decrypt-like name. */
fun emulationCandidates(full: FullListing): List<EmuCandidate> {
    val headers = full.headers.sortedBy { it.address }
    if (headers.isEmpty() || full.instructions.isEmpty()) return emptyList()
    val insns = full.instructions.sortedBy { it.address }
    val out = ArrayList<EmuCandidate>()
    val nameRegex = Regex("decrypt|deobf|unxor|xor|rc4|decode|obfusc", RegexOption.IGNORE_CASE)
    for ((idx, header) in headers.withIndex()) {
        if (out.size >= 10) break
        val nextAddr = headers.getOrNull(idx + 1)?.address ?: Long.MAX_VALUE
        val body = insns.filter { it.address >= header.address && it.address < nextAddr }
        if (body.isEmpty()) continue
        val hasXor = body.any {
            val m = it.mnemonic.lowercase()
            m.contains("eor") || m == "xor" || m.startsWith("xor") || m == "pxor" || m == "veor"
        }
        val hasLoop = body.any { it.target?.let { t -> t < it.address } == true }
        val named = nameRegex.containsMatchIn(header.name)
        if ((hasXor && (hasLoop || named)) || named) {
            out.add(EmuCandidate(header.address, header.name))
        }
    }
    return out
}

/** Suspicious encrypted-looking strings to feed to an emulated decryptor. */
fun emulationInputs(full: FullListing): List<String> {
    val out = ArrayList<String>()
    val seen = HashSet<String>()
    for (item in full.strings) {
        val s = item.string
        if (s.length !in 6..64) continue
        if (!looksSuspicious(s)) continue
        if (seen.add(s)) out.add(s)
        if (out.size >= 4) break
    }
    return out
}

/** Parse the hex `output` field of an emulation report into bytes. */
fun parseEmuOutput(hex: String?): ByteArray? {
    if (hex.isNullOrBlank()) return null
    return parseHexBytes(hex)
}

/** Render emulated output bytes as text if it is printable and improved. */
fun renderEmulated(input: String, output: ByteArray?): String? {
    if (output == null || output.isEmpty()) return null
    val inputBytes = input.toByteArray(Charsets.UTF_8)
    if (output.contentEquals(inputBytes)) return null
    if (printableRatio(output) < 0.85f) return null
    val text = renderText(output)
    if (text.count { it.isLetter() } < 2) return null
    if (printableScore(output) < printableScore(inputBytes) + 0.2f) return null
    return text
}

/** Printable UTF-8 text of emulator output bytes, or null when mostly binary. */
fun decodedBytesPreview(bytes: ByteArray): String? {
    if (bytes.isEmpty()) return null
    val text = String(bytes, Charsets.UTF_8).trimEnd('\u0000')
    if (text.isEmpty()) return null
    val printable = text.count { it.code in 0x20..0x7E || it == '\n' || it == '\r' || it == '\t' }
    if (printable * 10 < text.length * 9) return null
    return text
}

/** Pure synchronous part of the automatic scan (no emulation, no patching). */
fun runStaticDeobfScan(full: FullListing, syms: List<io.elftrace.app.core.models.SymsDTO>): DeobfReport =
    DeobfReport(
        decoded = scanDecodedStrings(full),
        stackStrings = scanStackStrings(full),
        patterns = scanObfuscation(full, syms),
        decryptors = emulationCandidates(full),
        decryptorInputs = emulationInputs(full),
        scannedAt = System.currentTimeMillis()
    )
