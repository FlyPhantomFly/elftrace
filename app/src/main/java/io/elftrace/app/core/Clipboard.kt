package io.elftrace.app.core

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast

/**
 * Copying text to the clipboard.
 *
 * A clipboard entry crosses a Binder transaction to the system, and that
 * transaction is capped (about 1 MB on most devices). A decompiled function or
 * a hex dump can be several MB, and `setPrimaryClip` then throws
 * `TransactionTooLargeException` from inside a click handler, crashing the app.
 * Large text is therefore cut to a safe size and the user is told.
 */
object Clipboard {
    /** Label used for the clip's description. */
    private const val LABEL = "ELFTrace"

    /**
     * Comfortably under the Binder limit: the parcel carries the text plus
     * overhead, and the cap differs per device (1 MB is the common figure).
     */
    const val MAX_CHARS = 400_000

    /**
     * Copies [text], cut to [MAX_CHARS] when longer. Returns whether it was
     * cut, so callers can say so in their toast.
     */
    fun copy(context: Context, text: String, label: String = LABEL): Boolean {
        val cut = text.length > MAX_CHARS
        val payload = if (cut) text.take(MAX_CHARS) else text
        val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        try {
            manager.setPrimaryClip(ClipData.newPlainText(label, payload))
        } catch (_: Exception) {
            // Some ROMs enforce a smaller cap; a shorter retry is better than
            // letting the exception reach the input dispatcher.
            try {
                manager.setPrimaryClip(ClipData.newPlainText(label, payload.take(64_000)))
                Toast.makeText(
                    context,
                    "Copied the first 64 KB (clipboard limit)",
                    Toast.LENGTH_SHORT
                ).show()
                return true
            } catch (_: Exception) {
                Toast.makeText(context, "Clipboard is not available", Toast.LENGTH_SHORT).show()
                return false
            }
        }
        if (cut) {
            Toast.makeText(
                context,
                "Copied ${MAX_CHARS / 1000}K of ${text.length / 1000}K chars (clipboard limit)",
                Toast.LENGTH_SHORT
            ).show()
        }
        return cut
    }
}
