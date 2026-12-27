package io.elftrace.app.core

import com.google.gson.JsonElement
import com.google.gson.JsonParser
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.StringReader

/** Plugin manifests as clipboard text, so they can travel between devices. */
object PluginBundle {
    /** One JSON array of [manifests]. */
    fun join(manifests: List<String>): String = manifests.joinToString(",\n", "[\n", "\n]") { it.trim() }

    /**
     * The manifests in [text]: an array of objects, one object, or objects one
     * after another. Text that is not JSON gives none, and reading stops at the
     * first part that is broken.
     */
    fun split(text: String): List<String> {
        val found = mutableListOf<String>()
        fun add(element: JsonElement) {
            when {
                element.isJsonObject -> found.add(element.toString())
                element.isJsonArray -> element.asJsonArray.forEach(::add)
            }
        }
        runCatching {
            val reader = JsonReader(StringReader(text.trim()))
            @Suppress("DEPRECATION")
            reader.isLenient = true
            while (reader.peek() != JsonToken.END_DOCUMENT) add(JsonParser.parseReader(reader))
        }
        return found
    }
}
