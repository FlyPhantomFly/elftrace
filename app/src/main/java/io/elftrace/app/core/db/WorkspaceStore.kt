package io.elftrace.app.core.db

import android.content.Context
import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Embedded
import androidx.room.Entity
import androidx.room.Index
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.Upsert
import androidx.room.migration.Migration
import androidx.room.withTransaction
import androidx.sqlite.db.SupportSQLiteDatabase
import java.io.File
import java.security.MessageDigest

/**
 * A binary the user has opened. The primary key is a content hash, not the
 * path: one binary can sit at several paths (the picker's cache copy, a file in
 * the home folder, a saved patched copy), so a path key would split its notes
 * across rows.
 */
@Entity(tableName = "sessions")
data class SessionRecord(
    @PrimaryKey val fileKey: String,
    val path: String,
    val displayName: String,
    val lastOpened: Long,
    val lastAddress: Long = 0L,
    val lastName: String = "",
    /** The user wants to keep it: its copy is in [io.elftrace.app.core.InputShelf]'s own folder. */
    @ColumnInfo(defaultValue = "0") val pinned: Boolean = false,
    /** The user's own name for it, empty for none. */
    @ColumnInfo(defaultValue = "") val label: String = "",
    /** [KIND_ELF], [KIND_HERMES] or [KIND_PACKAGE]: which way it opens. */
    @ColumnInfo(defaultValue = KIND_ELF) val kind: String = KIND_ELF,
    /** Bytes, 0 when it was last opened by a version that did not note it. */
    @ColumnInfo(defaultValue = "0") val size: Long = 0L
) {
    val title: String get() = label.ifEmpty { displayName }
}

const val KIND_ELF = "elf"
const val KIND_HERMES = "hermes"

/**
 * An app whose bytecode was edited. Its [SessionRecord.fileKey] comes from the
 * package name, not from content, and [SessionRecord.path] is that name.
 */
const val KIND_PACKAGE = "package"

/** A remembered file and how much of the user's work hangs on it. */
data class SessionNotes(
    @Embedded val session: SessionRecord,
    val renames: Int,
    val bookmarks: Int,
    val patches: Int
)

@Entity(tableName = "renames", primaryKeys = ["fileKey", "address"])
data class RenameRecord(
    val fileKey: String,
    val address: Long,
    val name: String
)

@Entity(tableName = "bookmarks")
data class BookmarkRecord(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val fileKey: String,
    val address: Long,
    val name: String,
    val note: String = "",
    val created: Long = System.currentTimeMillis()
)

/**
 * A name and type the user gave a parameter or local variable: [variable] is
 * the name the decompiler writes, [type] is empty when none was given.
 */
@Entity(tableName = "variables", primaryKeys = ["fileKey", "function", "variable"])
data class VariableRecord(
    val fileKey: String,
    val function: Long,
    val variable: String,
    val name: String,
    val type: String = ""
)

/**
 * One finished emulator run: [form] is the inputs, [report] what came back,
 * both as JSON. The newest few per function are kept.
 */
@Entity(tableName = "runs", indices = [Index(value = ["fileKey", "function"])])
data class RunRecord(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val fileKey: String,
    val function: Long,
    val form: String,
    val report: String,
    val created: Long = System.currentTimeMillis()
)

/** One applied patch. The native undo stack lives in memory only; this is the
 *  durable copy that lets a patch survive closing the binary. */
@Entity(tableName = "journal")
data class JournalRecord(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val fileKey: String,
    val address: Long,
    val kind: String,
    val original: ByteArray,
    val patched: ByteArray,
    val created: Long = System.currentTimeMillis()
) {
    override fun equals(other: Any?): Boolean = other is JournalRecord && other.id == id

    override fun hashCode(): Int = id.toInt()
}

/**
 * How many files stay in the workspace just for having been opened. One number
 * for the whole app: the screen shows this many chips after the pinned ones,
 * the database trims to it (the query below spells it out, Room cannot take a
 * constant), and `InputCache` keeps this many copies on disk so every chip can
 * reopen. A pinned file, or one with names, bookmarks, patches or a script, stays until
 * the user removes it.
 */
const val RECENT_LIMIT = 5

@Dao
interface WorkspaceDao {
    @Upsert
    suspend fun upsertSession(session: SessionRecord)

    // RECENT_LIMIT, written out because Room needs the literal.
    @Query(
        "DELETE FROM sessions WHERE pinned = 0 " +
            "AND fileKey NOT IN (SELECT fileKey FROM sessions ORDER BY lastOpened DESC LIMIT 5) " +
            "AND fileKey NOT IN (SELECT fileKey FROM renames) " +
            "AND fileKey NOT IN (SELECT fileKey FROM variables) " +
            "AND fileKey NOT IN (SELECT fileKey FROM bookmarks) " +
            "AND fileKey NOT IN (SELECT fileKey FROM journal) " +
            "AND fileKey NOT IN (:kept)"
    )
    suspend fun trimSessions(kept: Collection<String>)

    @Query("DELETE FROM renames WHERE fileKey NOT IN (SELECT fileKey FROM sessions)")
    suspend fun trimRenames()

    @Query("DELETE FROM bookmarks WHERE fileKey NOT IN (SELECT fileKey FROM sessions)")
    suspend fun trimBookmarks()

    @Query("DELETE FROM journal WHERE fileKey NOT IN (SELECT fileKey FROM sessions)")
    suspend fun trimJournal()

    @Query("DELETE FROM variables WHERE fileKey NOT IN (SELECT fileKey FROM sessions)")
    suspend fun trimVariables()

    @Query("DELETE FROM runs WHERE fileKey NOT IN (SELECT fileKey FROM sessions)")
    suspend fun trimRuns()

    @Insert
    suspend fun addRun(run: RunRecord): Long

    // RUNS_PER_FUNCTION, written out because Room needs the literal.
    @Query(
        "DELETE FROM runs WHERE fileKey = :fileKey AND function = :function AND id NOT IN " +
            "(SELECT id FROM runs WHERE fileKey = :fileKey AND function = :function ORDER BY id DESC LIMIT 10)"
    )
    suspend fun keepNewestRuns(fileKey: String, function: Long)

    @Query("SELECT * FROM runs WHERE fileKey = :fileKey ORDER BY id DESC")
    suspend fun runs(fileKey: String): List<RunRecord>

    @Query("DELETE FROM runs WHERE id = :id")
    suspend fun removeRun(id: Long)

    @Query("DELETE FROM runs WHERE fileKey = :fileKey")
    suspend fun forgetRuns(fileKey: String)

    @Query("DELETE FROM variables WHERE fileKey = :fileKey")
    suspend fun forgetVariables(fileKey: String)

    @Upsert
    suspend fun saveVariable(variable: VariableRecord)

    @Query("DELETE FROM variables WHERE fileKey = :fileKey AND function = :function AND variable = :variable")
    suspend fun removeVariable(fileKey: String, function: Long, variable: String)

    @Query("SELECT * FROM variables WHERE fileKey = :fileKey ORDER BY function, variable")
    suspend fun variables(fileKey: String): List<VariableRecord>

    @Query("DELETE FROM renames WHERE fileKey = :fileKey")
    suspend fun forgetRenames(fileKey: String)

    @Query("DELETE FROM bookmarks WHERE fileKey = :fileKey")
    suspend fun forgetBookmarks(fileKey: String)

    @Query("UPDATE sessions SET lastAddress = :address, lastName = :name WHERE fileKey = :fileKey")
    suspend fun savePosition(fileKey: String, address: Long, name: String)

    @Query("SELECT * FROM sessions WHERE fileKey = :fileKey")
    suspend fun session(fileKey: String): SessionRecord?

    @Query(
        "SELECT *, " +
            "(SELECT COUNT(*) FROM renames r WHERE r.fileKey = s.fileKey) + " +
            "(SELECT COUNT(*) FROM variables v WHERE v.fileKey = s.fileKey) AS renames, " +
            "(SELECT COUNT(*) FROM bookmarks b WHERE b.fileKey = s.fileKey) AS bookmarks, " +
            "(SELECT COUNT(*) FROM journal j WHERE j.fileKey = s.fileKey) AS patches " +
            "FROM sessions s ORDER BY pinned DESC, lastOpened DESC"
    )
    suspend fun files(): List<SessionNotes>

    @Query("UPDATE sessions SET pinned = :pinned WHERE fileKey = :fileKey")
    suspend fun setPinned(fileKey: String, pinned: Boolean)

    @Query("UPDATE sessions SET label = :label WHERE fileKey = :fileKey")
    suspend fun setLabel(fileKey: String, label: String)

    @Query("DELETE FROM sessions WHERE fileKey = :fileKey")
    suspend fun forgetSession(fileKey: String)

    @Upsert
    suspend fun saveRename(rename: RenameRecord)

    @Upsert
    suspend fun saveRenames(renames: List<RenameRecord>)

    @Query("SELECT * FROM renames WHERE fileKey = :fileKey ORDER BY address")
    suspend fun renames(fileKey: String): List<RenameRecord>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun addBookmark(bookmark: BookmarkRecord): Long

    @Query("UPDATE bookmarks SET note = :note WHERE fileKey = :fileKey AND address = :address")
    suspend fun setNote(fileKey: String, address: Long, note: String)

    @Query("DELETE FROM bookmarks WHERE fileKey = :fileKey AND address = :address")
    suspend fun removeBookmark(fileKey: String, address: Long)

    @Query("SELECT * FROM bookmarks WHERE fileKey = :fileKey ORDER BY address")
    suspend fun bookmarks(fileKey: String): List<BookmarkRecord>

    @Insert
    suspend fun appendJournal(entry: JournalRecord): Long

    @Query("DELETE FROM journal WHERE id = :id")
    suspend fun removeJournal(id: Long)

    @Query("DELETE FROM journal WHERE id = (SELECT id FROM journal WHERE fileKey = :fileKey AND address = :address ORDER BY id DESC LIMIT 1)")
    suspend fun removeLatestJournalAt(fileKey: String, address: Long)

    @Query("SELECT * FROM journal WHERE fileKey = :fileKey ORDER BY id")
    suspend fun journal(fileKey: String): List<JournalRecord>

    @Query("DELETE FROM journal WHERE fileKey = :fileKey")
    suspend fun clearJournal(fileKey: String)
}

@Database(
    entities = [
        SessionRecord::class, RenameRecord::class, BookmarkRecord::class, JournalRecord::class,
        VariableRecord::class, RunRecord::class
    ],
    version = 4,
    // app/schemas/: what a migration from an earlier version starts from.
    exportSchema = true
)
abstract class WorkspaceDatabase : RoomDatabase() {
    abstract fun dao(): WorkspaceDao
}

/** 3.5: pinned files, the user's own names for files, Hermes bundles. */
internal val MIGRATION_1_2 = object : Migration(1, 2) {
    override fun migrate(db: SupportSQLiteDatabase) {
        db.execSQL("ALTER TABLE sessions ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE sessions ADD COLUMN label TEXT NOT NULL DEFAULT ''")
        db.execSQL("ALTER TABLE sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'elf'")
        db.execSQL("ALTER TABLE sessions ADD COLUMN size INTEGER NOT NULL DEFAULT 0")
    }
}

/** 4.1: names and types of variables in decompiled code. */
internal val MIGRATION_2_3 = object : Migration(2, 3) {
    override fun migrate(db: SupportSQLiteDatabase) {
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS `variables` (`fileKey` TEXT NOT NULL, `function` INTEGER NOT NULL, " +
                "`variable` TEXT NOT NULL, `name` TEXT NOT NULL, `type` TEXT NOT NULL, " +
                "PRIMARY KEY(`fileKey`, `function`, `variable`))"
        )
    }
}

/** 4.1: emulator runs, to run again and compare. */
internal val MIGRATION_3_4 = object : Migration(3, 4) {
    override fun migrate(db: SupportSQLiteDatabase) {
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS `runs` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                "`fileKey` TEXT NOT NULL, `function` INTEGER NOT NULL, `form` TEXT NOT NULL, " +
                "`report` TEXT NOT NULL, `created` INTEGER NOT NULL)"
        )
        db.execSQL("CREATE INDEX IF NOT EXISTS `index_runs_fileKey_function` ON `runs` (`fileKey`, `function`)")
    }
}

/**
 * The app's workspace: recent files, last position per binary, renames,
 * bookmarks and the patch journal.
 *
 * Every method suspends; callers use the ViewModel's single native dispatcher
 * so database work never runs on the main thread.
 */
class WorkspaceStore internal constructor(private val db: WorkspaceDatabase) {

    companion object {
        fun create(context: Context): WorkspaceStore = WorkspaceStore(
            Room.databaseBuilder(
                context.applicationContext,
                WorkspaceDatabase::class.java,
                "elftrace_workspace.db"
            ).addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4).build()
        )

        /** SHA-256 of the file contents, hex encoded. */
        fun fileKey(file: File): String {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    digest.update(buf, 0, n)
                }
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        }
    }

    /** [kept]: files with work outside the database, which are not trimmed either. */
    suspend fun touchSession(
        fileKey: String,
        path: String,
        displayName: String,
        kind: String = KIND_ELF,
        size: Long = 0L,
        kept: Set<String> = emptySet()
    ) = db.withTransaction {
        val existing = db.dao().session(fileKey)
        db.dao().upsertSession(
            (existing ?: SessionRecord(fileKey, path, displayName, 0L)).copy(
                path = path,
                displayName = displayName,
                lastOpened = System.currentTimeMillis(),
                kind = kind,
                size = size
            )
        )
        // A session with rows in these is not trimmed; this only clears rows
        // whose session an earlier version dropped.
        db.dao().trimSessions(kept)
        db.dao().trimRenames()
        db.dao().trimBookmarks()
        db.dao().trimJournal()
        db.dao().trimVariables()
        db.dao().trimRuns()
    }

    suspend fun savePosition(fileKey: String, address: Long, name: String) =
        db.dao().savePosition(fileKey, address, name)

    suspend fun session(fileKey: String): SessionRecord? = db.dao().session(fileKey)

    /** Every remembered file, the pinned ones first, then by when it was opened. */
    suspend fun files(): List<SessionNotes> = db.dao().files()

    suspend fun setPinned(fileKey: String, pinned: Boolean) = db.dao().setPinned(fileKey, pinned)

    suspend fun setLabel(fileKey: String, label: String) = db.dao().setLabel(fileKey, label.trim())

    suspend fun clearRenames(fileKey: String) = db.dao().forgetRenames(fileKey)

    suspend fun clearBookmarks(fileKey: String) = db.dao().forgetBookmarks(fileKey)

    suspend fun forgetSession(fileKey: String) = db.withTransaction {
        db.dao().forgetSession(fileKey)
        db.dao().forgetRenames(fileKey)
        db.dao().forgetBookmarks(fileKey)
        db.dao().clearJournal(fileKey)
        db.dao().forgetVariables(fileKey)
        db.dao().forgetRuns(fileKey)
    }

    suspend fun saveRename(fileKey: String, address: Long, name: String) =
        db.dao().saveRename(RenameRecord(fileKey, address, name))

    /** All or none: Room writes a list in one transaction. */
    suspend fun saveRenames(fileKey: String, names: List<Pair<Long, String>>) =
        db.dao().saveRenames(names.map { (address, name) -> RenameRecord(fileKey, address, name) })

    suspend fun renames(fileKey: String): List<RenameRecord> = db.dao().renames(fileKey)

    suspend fun addBookmark(fileKey: String, address: Long, name: String, note: String = "") =
        db.dao().addBookmark(BookmarkRecord(fileKey = fileKey, address = address, name = name, note = note))

    suspend fun setNote(fileKey: String, address: Long, note: String) =
        db.dao().setNote(fileKey, address, note)

    suspend fun removeBookmark(fileKey: String, address: Long) =
        db.dao().removeBookmark(fileKey, address)

    suspend fun bookmarks(fileKey: String): List<BookmarkRecord> = db.dao().bookmarks(fileKey)

    /** Saves the variable's name and type, or forgets it when both are empty. */
    suspend fun saveVariable(fileKey: String, function: Long, variable: String, name: String, type: String) {
        if (name.isBlank() && type.isBlank()) {
            db.dao().removeVariable(fileKey, function, variable)
        } else {
            db.dao().saveVariable(VariableRecord(fileKey, function, variable, name.ifBlank { variable }, type.trim()))
        }
    }

    suspend fun variables(fileKey: String): List<VariableRecord> = db.dao().variables(fileKey)

    suspend fun clearVariables(fileKey: String) = db.dao().forgetVariables(fileKey)

    /** Keeps a run and drops the oldest of the function beyond the newest 10; returns the new row. */
    suspend fun saveRun(fileKey: String, function: Long, form: String, report: String): Long = db.withTransaction {
        val id = db.dao().addRun(RunRecord(fileKey = fileKey, function = function, form = form, report = report))
        db.dao().keepNewestRuns(fileKey, function)
        id
    }

    /** The runs of a file, the newest first. */
    suspend fun runs(fileKey: String): List<RunRecord> = db.dao().runs(fileKey)

    suspend fun removeRun(id: Long) = db.dao().removeRun(id)

    /** Returns the new row, for [removeJournal]. */
    suspend fun appendJournal(
        fileKey: String,
        address: Long,
        kind: String,
        original: ByteArray,
        patched: ByteArray
    ): Long = db.dao().appendJournal(
        JournalRecord(fileKey = fileKey, address = address, kind = kind, original = original, patched = patched)
    )

    suspend fun removeJournal(id: Long) = db.dao().removeJournal(id)

    suspend fun removeLatestJournalAt(fileKey: String, address: Long) =
        db.dao().removeLatestJournalAt(fileKey, address)

    suspend fun journal(fileKey: String): List<JournalRecord> = db.dao().journal(fileKey)

    suspend fun clearJournal(fileKey: String) = db.dao().clearJournal(fileKey)

    /**
     * Makes [rows] the whole journal of [fileKey], with a session for it. With
     * no rows the session goes too, unless the user pinned or named it.
     */
    suspend fun replaceJournal(
        fileKey: String, path: String, displayName: String, kind: String, rows: List<JournalRecord>
    ) = db.withTransaction {
        val dao = db.dao()
        val known = dao.session(fileKey)
        dao.clearJournal(fileKey)
        if (rows.isEmpty() && known?.pinned != true && known?.label.isNullOrEmpty()) {
            dao.forgetSession(fileKey)
        } else {
            dao.upsertSession(
                (known ?: SessionRecord(fileKey, path, displayName, 0L)).copy(
                    path = path, displayName = displayName, lastOpened = System.currentTimeMillis(), kind = kind
                )
            )
            rows.forEach { dao.appendJournal(it) }
        }
    }

    /**
     * Merges imported notes in one transaction. [session] is added when the
     * file is not in the workspace yet; [notes] sets the note of a bookmark
     * that exists. Journal rows go after the ones there, so they replay last.
     */
    suspend fun importNotes(
        fileKey: String,
        session: SessionRecord?,
        renames: List<RenameRecord>,
        bookmarks: List<BookmarkRecord>,
        notes: List<Pair<Long, String>>,
        journal: List<JournalRecord>,
        variables: List<VariableRecord> = emptyList()
    ) = db.withTransaction {
        val dao = db.dao()
        if (session != null && dao.session(session.fileKey) == null) dao.upsertSession(session)
        if (renames.isNotEmpty()) dao.saveRenames(renames)
        bookmarks.forEach { dao.addBookmark(it) }
        notes.forEach { (address, note) -> dao.setNote(fileKey, address, note) }
        journal.forEach { dao.appendJournal(it) }
        variables.forEach { dao.saveVariable(it) }
    }

    fun close() = db.close()
}
