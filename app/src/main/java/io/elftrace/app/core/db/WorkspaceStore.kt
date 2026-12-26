package io.elftrace.app.core.db

import android.content.Context
import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Embedded
import androidx.room.Entity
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
    /** [KIND_ELF] or [KIND_HERMES]: which way it opens. */
    @ColumnInfo(defaultValue = KIND_ELF) val kind: String = KIND_ELF,
    /** Bytes, 0 when it was last opened by a version that did not note it. */
    @ColumnInfo(defaultValue = "0") val size: Long = 0L
) {
    val title: String get() = label.ifEmpty { displayName }
}

const val KIND_ELF = "elf"
const val KIND_HERMES = "hermes"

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
            "(SELECT COUNT(*) FROM renames r WHERE r.fileKey = s.fileKey) AS renames, " +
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
    entities = [SessionRecord::class, RenameRecord::class, BookmarkRecord::class, JournalRecord::class],
    version = 2,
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
            ).addMigrations(MIGRATION_1_2).build()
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
        journal: List<JournalRecord>
    ) = db.withTransaction {
        val dao = db.dao()
        if (session != null && dao.session(session.fileKey) == null) dao.upsertSession(session)
        if (renames.isNotEmpty()) dao.saveRenames(renames)
        bookmarks.forEach { dao.addBookmark(it) }
        notes.forEach { (address, note) -> dao.setNote(fileKey, address, note) }
        journal.forEach { dao.appendJournal(it) }
    }

    fun close() = db.close()
}
