package io.elftrace.app.core.models

/** A decoded string: one of the file's, or what a decryptor returned. */
data class DeobfDecoded(
    val address: Long = 0,
    val original: String = "",
    val text: String = "",
    val label: String = "",
    /** `strings` or `emulation`. */
    val source: String = "strings"
)

data class DeobfStackString(val address: Long = 0, val text: String = "")

data class DeobfFinding(
    val kind: String = "",
    val title: String = "",
    val detail: String = "",
    val address: Long = 0,
    /** The instruction can be replaced by a NOP. */
    val patchable: Boolean = false,
    /** Skipping it changes nothing but the check: what "Auto NOP" may take. */
    val safe: Boolean = false
)

/** A function that looks like it decrypts a buffer. */
data class DeobfCandidate(val address: Long = 0, val name: String = "")

/** The deobfuscation scan of the open library. */
data class DeobfReport(
    val decoded: List<DeobfDecoded> = emptyList(),
    val emulated: List<DeobfDecoded> = emptyList(),
    val stack_strings: List<DeobfStackString> = emptyList(),
    val patterns: List<DeobfFinding> = emptyList(),
    val decryptors: List<DeobfCandidate> = emptyList(),
    /** Strings of the file that look like ciphertext, to give a decryptor. */
    val decryptor_inputs: List<String> = emptyList(),
    val truncated: Boolean = false
) {
    val isEmpty: Boolean
        get() = decoded.isEmpty() &&
            emulated.isEmpty() &&
            stack_strings.isEmpty() &&
            patterns.isEmpty() &&
            decryptors.isEmpty()
}

data class DecodedText(val label: String = "", val text: String = "")

/** What the decoder made of the text it was given. */
data class DecodeReply(val results: List<DecodedText> = emptyList(), val status: String = "")
