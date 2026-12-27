package io.elftrace.app.core

import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class FontImportTest {
    @get:Rule
    val folder = TemporaryFolder()

    private fun font(magic: ByteArray, last: Int = 0) = magic + ByteArray(20) { if (it == 19) last.toByte() else 0 }
    private val trueType = byteArrayOf(0, 1, 0, 0)

    @Test
    fun `a font is copied, and a changed one gets a new name`() {
        val dir = folder.newFolder()
        val one = FontImport.copy(font(trueType).inputStream(), dir)
        val open = FontImport.copy(font("OTTO".toByteArray()).inputStream(), dir)
        val changed = FontImport.copy(font(trueType, last = 1).inputStream(), dir)
        assertNotEquals(one, changed)
        assertEquals(3, dir.listFiles()!!.size)

        dir.resolve("notes.txt").writeText("kept")
        FontImport.keepOnly(dir, changed)
        assertEquals(setOf(changed.name, "notes.txt"), dir.list()!!.toSet())
        assertEquals(false, open.exists())
        FontImport.keepOnly(dir, null)
        assertEquals(setOf("notes.txt"), dir.list()!!.toSet())
    }

    @Test
    fun `other files and huge ones are refused without a trace`() {
        val dir = folder.newFolder()
        assertThrows(IOException::class.java) { FontImport.copy("not a font at all".byteInputStream(), dir) }
        assertThrows(IOException::class.java) { FontImport.copy(trueType.inputStream(), dir) }
        assertThrows(IOException::class.java) { FontImport.copy(font(trueType).inputStream(), dir, limit = 10) }
        assertEquals(0, dir.list()!!.size)
    }
}
