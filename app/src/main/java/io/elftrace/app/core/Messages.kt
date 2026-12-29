package io.elftrace.app.core

import android.net.Uri
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/** A file the app wrote for the user, as other apps can open it. */
data class SavedFile(val uri: Uri, val name: String)

/** A button beside a message; [label] is English and translated when shown. */
class MessageAction(val label: String, val run: () -> Unit)

/** One line for the user. An [error] stays until it is dismissed. */
class Message(
    val id: Long,
    val text: String,
    val error: Boolean,
    val file: SavedFile? = null,
    val action: MessageAction? = null
)

/**
 * What the app has to say about something that just happened. The newest message
 * replaces the one before; the message bar shows it over any sheet that is open.
 */
object Messages {
    private val ids = AtomicLong()
    private val _current = MutableStateFlow<Message?>(null)
    val current: StateFlow<Message?> = _current.asStateFlow()

    fun show(text: String, error: Boolean = isFailure(text), action: MessageAction? = null) {
        // Every export says where it went in these words; the file it means can be opened.
        val file = text.takeIf { it.startsWith(SAVED) }?.removePrefix(SAVED)?.let(BinaryExport::savedAt)
        _current.value = Message(ids.incrementAndGet(), text, error, file, action)
    }

    /** Takes [id] away, unless a newer message has replaced it. */
    fun dismiss(id: Long) = _current.update { if (it?.id == id) null else it }

    private const val SAVED = "Saved to "
    private val FAILURE = Regex(
        """^(Error\b|Failed|Could not|Cannot|No app|Clipboard is not|Not a |Invalid|Android has no|Too much for)""" +
            """|\b(failed|cannot|could not|is gone|refused|no longer)\b"""
    )

    /** Whether [text] reports that something did not work, in the words the app uses for it. */
    internal fun isFailure(text: String): Boolean = FAILURE.containsMatchIn(text)
}
