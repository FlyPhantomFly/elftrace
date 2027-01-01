package io.elftrace.app.viewmodel

import com.google.gson.Gson
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import io.elftrace.app.core.db.JournalRecord
import io.elftrace.app.core.db.KIND_PACKAGE
import io.elftrace.app.core.db.WorkspaceStore
import io.elftrace.app.core.models.DexEdit
import java.security.MessageDigest

/**
 * One change to an app's bytecode with the SHA-256 of the DEX it was made to:
 * after an update of the app it must not go into code nobody looked at.
 */
data class KeptDexEdit(val edit: DexEdit, val dexSha256: String) {
    /** Both change the same instruction, or one of them the whole method. */
    fun clashesWith(other: KeptDexEdit): Boolean =
        dexSha256 == other.dexSha256 && edit.copy(dex = other.edit.dex).sameSpot(other.edit)
}

/** True when this edit and [other] cannot both be made. */
internal fun DexEdit.sameSpot(other: DexEdit): Boolean {
    if (dex != other.dex ||
        descriptor != other.descriptor ||
        method != other.method ||
        signature != other.signature
    ) {
        return false
    }
    if (kind == RETURN || kind == "body" || other.kind == RETURN || other.kind == "body") return true
    return when {
        kind == "call" && other.kind == "call" -> position == other.position
        kind == "add_method" || kind == "add_field" || kind == "add_class" ->
            kind == other.kind && smali == other.smali
        else -> kind == other.kind && at == other.at
    }
}

private const val RETURN = "return"

/** The app that edits belong to. [packageName] is empty when its manifest names none. */
data class EditedApp(val key: String, val packageName: String, val label: String)

/** The bytecode edits the workspace keeps, by app. */
class DexEdits(private val store: WorkspaceStore) {
    suspend fun load(key: String): List<KeptDexEdit> = store.journal(key).mapNotNull(::decode)

    /** Keeps exactly [edits] for [app]; an app without any leaves the list of recent files. */
    suspend fun save(app: EditedApp, edits: List<KeptDexEdit>) =
        store.replaceJournal(app.key, app.packageName, app.label, KIND_PACKAGE, edits.map { record(app.key, it) })

    companion object {
        internal const val JOURNAL = "dex"
        private val KINDS = setOf(RETURN, "constant", "branch", "body", "call", "add_method", "add_field", "add_class")
        private val gson = Gson()

        fun keyOf(packageName: String): String = sha256("package:$packageName")

        /** For code whose package has no name, such as a DEX file on its own. */
        fun keyOf(dexHashes: Collection<String>): String = sha256("dex:" + dexHashes.sorted().joinToString(","))

        /** The edit in [record], or null when it is something else or cannot be read. */
        fun decode(record: JournalRecord): KeptDexEdit? {
            if (record.kind != JOURNAL) return null
            return runCatching { JsonParser.parseString(record.patched.decodeToString()).asJsonObject }
                .getOrNull()?.let(::read)
        }

        fun record(fileKey: String, kept: KeptDexEdit) = JournalRecord(
            fileKey = fileKey,
            address = (kept.edit.at ?: 0).toLong(),
            kind = JOURNAL,
            original = ByteArray(0),
            patched = gson.toJson(write(kept)).encodeToByteArray()
        )

        /** As a notes file has it: the engine's words for the edit, and the DEX it belongs to. */
        fun write(kept: KeptDexEdit): JsonObject = gson.toJsonTree(kept.edit).asJsonObject.apply {
            addProperty("dex_sha256", kept.dexSha256)
        }

        /** The reverse of [write]; null when a part is missing or makes no sense. */
        fun read(row: JsonObject): KeptDexEdit? {
            fun text(name: String) = row.get(name)
                ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
            val at = row.get("at")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asInt
            val kind = text("kind")?.takeIf { it in KINDS } ?: return null
            val value = text("value")
            val smali = text("smali")
            val position = text("position")
            val target = text("target")
            if (kind == "constant" || kind == "branch") {
                if (at == null || at < 0) return null
            }
            if (kind == "constant" && value == null) return null
            if ((kind == "body" || kind == "add_method" || kind == "add_field" || kind == "add_class") &&
                smali.isNullOrEmpty()
            ) {
                return null
            }
            if (kind == "call" && (position == null || target == null)) return null
            return KeptDexEdit(
                DexEdit(
                    dex = text("dex") ?: return null,
                    descriptor = text("class") ?: return null,
                    method = text("method") ?: return null,
                    signature = text("signature") ?: return null,
                    kind = kind, at = at, value = value,
                    smali = smali, position = position, target = target
                ),
                dexSha256 = text("dex_sha256") ?: return null
            )
        }

        private fun sha256(text: String): String =
            MessageDigest.getInstance("SHA-256").digest(text.encodeToByteArray()).joinToString("") { "%02x".format(it) }
    }
}
